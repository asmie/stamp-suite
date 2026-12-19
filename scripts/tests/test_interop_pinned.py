"""Replay the pinned peer's wire evidence without requiring peer binaries."""
import contextlib
import copy
import gzip
import hmac
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import interop_apps as apps
import summarize_interop_apps as summary


class PinnedInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        capture = json.loads((Path(__file__).parent / 'fixtures/interop-pinned.json').read_text())
        profile, configs, digest = apps.pinned_profile()
        cls.specs = profile['cases']
        cls.recorded = dict(suite='pinned', peer_revisions=capture['peer_revisions'],
                            expectations_sha256=capture['expectations_sha256'],
                            runner_sha256='0'*64, binary_sha256={'tea': '1'*64, 'stamp': '2'*64},
                            started_utc='start', completed_utc='end', expected=len(configs), cases=[])
        if digest != capture['expectations_sha256']:
            raise ValueError('refresh pinned captures after changing expectations')
        for i, (config, packets) in enumerate(zip(configs, capture['cases'], strict=True)):
            if config['sender'] == 'stamp':
                output = json.dumps(dict(type='summary', packets_sent=config['count'],
                                         packets_received=packets['accepted']))
            else:
                output = 'Deserialized response:' if packets['accepted'] else 'No response'
            cls.recorded['cases'].append(dict(config, id=i, wire=packets['wire'], sender_stdout=output,
                                              sender_exit=0, reflector_exited_early=False, reflector_exit=-9,
                                              provision_response=json.dumps(dict(ssid=42, key=apps.KEY))))

    def setUp(self):
        self.report = copy.deepcopy(self.recorded)
        self.cases = self.report['cases']

    def score(self, i):
        case = self.cases[i]
        decoded = apps.examine(case, case)
        return summary.evaluate(case, self.specs[i], decoded, summary.audit(case, decoded))[0]

    def run_summary(self, directory, *options):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return summary.main([str(directory), *options])

    def test_pinned_verdicts_and_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory / 'run.json.gz'
            path.write_bytes(gzip.compress(json.dumps(self.report).encode()))
            self.assertEqual(self.run_summary(directory, '--check'), 0)
            index = json.loads((directory / 'index.json').read_text())
            self.assertEqual(index['totals']['verdicts'], {
                'base': 4, 'extensions': 4, 'known-incompatibility': 2, 'unsupported': 1, 'rejected': 1})
            results = index['reports'][0]['cases']
            self.assertEqual(results[4]['validated_extensions'], 'time+cos')
            self.assertTrue(results[10]['base_accepted'])
            self.assertFalse(results[10]['validated_extensions'])
            self.cases[0]['wire'].pop()
            path.write_bytes(gzip.compress(json.dumps(self.report).encode()))
            self.assertEqual(self.run_summary(directory, '--check'), 1)
            self.cases[1]['sender_timeout'] = True
            path.write_bytes(gzip.compress(json.dumps(self.report).encode()))
            self.assertEqual(self.run_summary(directory, '--check'), 2)

    def test_reparse_wire_instead_of_trusting_cached_success(self):
        self.assertEqual(self.score(4), 'extensions')
        reply = self.cases[4]['wire'][1]
        original = reply['hex']
        for bad in (original[:70], original[:-2], original + '00', original[:88],
                    original[:88] + '80' + original[90:], original[:-8] + '00000000'):
            with self.subTest(packet=bad):
                reply['hex'] = bad
                self.assertEqual(self.score(4), 'regression')
        reply['hex'] = original
        reply['tos'] = 0
        self.assertEqual(self.score(4), 'regression')

    def test_missing_and_duplicate_replies(self):
        wire = self.cases[0]['wire']
        wire[-1] = wire[1]
        self.assertEqual(self.score(0), 'regression')
        wire[:] = [r for r in wire if r['direction'] == 'request']
        self.assertEqual(self.score(0), 'regression')

    def test_bad_hmac_in_either_direction(self):
        for i, offset in ((2, 96), (6, -1), (7, -1)):
            for record in (0, 1):
                with self.subTest(case=i, record=record):
                    self.cases[i] = copy.deepcopy(self.recorded['cases'][i])
                    packet = self.cases[i]['wire'][record]
                    data = bytearray.fromhex(packet['hex'])
                    data[offset] ^= 1
                    packet['hex'] = data.hex()
                    self.assertEqual(self.score(i), 'regression')

    def test_teaparty_sender_must_accept_the_response(self):
        self.cases[3]['sender_stderr'] = 'InvalidSignature'
        self.assertEqual(self.score(3), 'regression')

    def test_exceptions_are_exact(self):
        for i in (8, 9, 10):
            with self.subTest(case=i):
                reply = self.cases[i]['wire'][1]
                raw = bytearray.fromhex(reply['hex'])
                offset = apps.tlvs(raw, self.cases[i]['sender_auth'])[-1]['offset']
                raw[offset] = 0
                reply['hex'] = raw.hex()
                self.assertEqual(self.score(i), 'regression')
                self.cases[i]['wire'].pop(1)
                self.assertEqual(self.score(i), 'regression')

    def test_wrong_key_needs_real_requests_and_no_acceptance(self):
        case = self.cases[11]
        self.assertEqual(self.score(11), 'rejected')
        case['wire'].append(self.cases[2]['wire'][1])
        self.assertEqual(self.score(11), 'regression')
        case['wire'].pop()
        case['sender_stdout'] = self.cases[2]['sender_stdout']
        self.assertEqual(self.score(11), 'regression')
        case['sender_stdout'] = self.recorded['cases'][11]['sender_stdout']
        case['wire'][0] = self.cases[2]['wire'][0]
        self.assertEqual(self.score(11), 'regression')

    def test_setup_failure_cannot_satisfy_rejection(self):
        for change in (dict(sender_stdout='{}'), dict(sender_exit=1), dict(reflector_exited_early=True),
                       dict(wire=[]), dict(harness_error='bind failed'), dict(provision_response='null')):
            with self.subTest(change=change):
                self.cases[11] = {**self.recorded['cases'][11], **change}
                self.assertEqual(self.score(11), 'infrastructure-error')

    def test_check_requires_pinned_complete_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self.assertEqual(self.run_summary(directory, '--check'), 2)
            path = directory / 'run.json'
            for change in (dict(suite='smoke'), dict(peer_revisions={'tea': 'a'*40}),
                           dict(expectations_sha256='b'*64), dict(completed_utc=None),
                           dict(cases=self.cases[:-1], expected=len(self.cases)-1),
                           dict(cases=[dict(self.cases[0], sender='tea'), *self.cases[1:]])):
                with self.subTest(fields=list(change)):
                    path.write_text(json.dumps({**self.report, **change}))
                    self.assertEqual(self.run_summary(directory, '--check'), 2)
            self.cases[0]['wire'][0]['hex'] = 'corrupt'
            path.write_text(json.dumps(self.report))
            self.assertEqual(self.run_summary(directory, '--check'), 2)

    def test_exploratory_exchange_is_unscored(self):
        case = self.cases[0]
        apps.examine(case, case)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            report = dict(expected=1, cases=[case], runner_sha256='0'*64, started_utc='start')
            (directory / 'legacy.json').write_text(json.dumps(report))
            self.assertEqual(self.run_summary(directory), 0)
            index = json.loads((directory / 'index.json').read_text())
            self.assertEqual(index['totals']['verdicts'], {'unscored': 1})
            self.assertEqual(self.run_summary(directory, '--check'), 2)

    def light_report(self):
        profile, configs, digest = apps.pinned_profile('light')
        report = dict(self.report, suite='light', expected=len(configs), cases=[],
                      expectations_sha256=digest, binary_sha256={str(i): 'a'*64 for i in range(4)},
                      peer_revisions={k: v['revision'] for k, v in profile['peers'].items()})
        # Reuse the recorded open exchange with the Light zero session field.
        for i, config in enumerate(configs):
            case = copy.deepcopy(self.cases[0])
            case.update(config, id=i)
            for record in case['wire']:
                record['hex'] = record['hex'][:28] + '0000' + record['hex'][32:]
            if case['sender'] == 'twampy':
                case['sender_stdout'] = ''.join(
                    f'Reply from {case["ip"]} [rseq={n} sseq={n} rtt=0.1ms]\n' for n in range(2))
            if case['sender'] == 'cujo':
                case['sender_stdout'] = 'Snd#,Rcv#,LOST\n0,0,0\n1,1,0\n'
            report['cases'].append(case)
        return report

    def stamplite_report(self):
        capture = json.loads((Path(__file__).parent / 'fixtures/interop-stamplite.json').read_text())
        _, configs, digest = apps.pinned_profile('stamplite')
        self.assertEqual(digest, capture['expectations_sha256'])
        report = dict(self.report, suite='stamplite', expected=len(configs), cases=[],
                      expectations_sha256=digest, binary_sha256={str(i): 'a'*64 for i in range(3)},
                      peer_revisions=capture['peer_revisions'])
        for i, (config, packets) in enumerate(zip(configs, capture['cases'], strict=True)):
            wire = [dict(direction='reply' if n % 2 else 'request', hex=data, tos=0)
                    for n, data in enumerate(packets['wire'])]
            case = dict(config, id=i, wire=wire, sender_exit=0, reflector_exited_early=False,
                        reflector_exit=-2, sender_stdout='Sending 2 STAMP probes')
            if config['sender'] == 'stamp':
                case['sender_stdout'] = json.dumps(dict(type='summary', packets_sent=2, packets_received=2))
            else:
                case['sender_artifacts'] = {'json': '\n'.join(map(json.dumps, packets['received']))}
            report['cases'].append(case)
        return report

    def arcana_report(self):
        capture = json.loads((Path(__file__).parent / 'fixtures/interop-arcana.json').read_text())
        _, configs, digest = apps.pinned_profile('arcana')
        self.assertEqual(digest, capture['expectations_sha256'])
        report = dict(self.report, suite='arcana', expected=len(configs), cases=[],
                      expectations_sha256=digest, binary_sha256={str(i): 'a'*64 for i in range(3)},
                      platform=capture['platform'], peer_revisions=capture['peer_revisions'])
        for i, (config, packets) in enumerate(zip(configs, capture['cases'], strict=True)):
            wire = [dict(direction='reply' if n % 2 else 'request', hex=data, tos=0)
                    for n, data in enumerate(packets['wire'])]
            if config['sender'] == 'stamp':
                validation = dict(hmac=packets['hmac'], rejected_replies=0)
                measures = dict(direct_measurement=packets['dm'], tlv_validation=validation)
                output = json.dumps(dict(type='summary', packets_sent=2, packets_received=2,
                                         measurements=measures))
            else:
                output = packets['output']
            report['cases'].append(dict(config, id=i, wire=wire, sender_stdout=output,
                                        sender_exit=0, reflector_exited_early=False, reflector_exit=0))
        return report

    def test_arcana_gate_requires_complete_freebsd_evidence(self):
        report = self.arcana_report()
        self.assertEqual(len(summary.report_specs(report)), 16)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'arcana.json'
            path.write_text(json.dumps(report))
            self.assertEqual(self.run_summary(path.parent, '--require', 'arcana'), 0)
            totals = json.loads((path.parent / 'index.json').read_text())['totals']
            self.assertEqual(totals['verdicts'], {'extensions': 16})
            for change in (dict(platform='Linux'), dict(peer_revisions={}),
                           dict(cases=report['cases'][:-1], expected=15), dict(expectations_sha256='')):
                path.write_text(json.dumps(dict(report, **change)))
                self.assertEqual(self.run_summary(path.parent, '--require', 'arcana'), 2)

    def test_arcana_counter_changes_fail_even_with_valid_hmac(self):
        report = self.arcana_report()
        self.specs = summary.report_specs(report)
        self.cases = report['cases']
        for i, packet, counter in ((0, 1, 1), (1, 3, 2), (8, 2, 0), (9, 1, 2)):
            with self.subTest(case=i, packet=packet):
                record = self.cases[i]['wire'][packet]
                data = bytearray.fromhex(record['hex'])
                dm = next(f for f in apps.tlvs(data, True) if f['type'] == 5)
                data[dm['offset'] + 7 + 4 * counter] ^= 1
                data[-16:] = hmac.digest(apps.KEY.encode(), data[:4] + data[112:-20], 'sha256')[:16]
                record['hex'] = data.hex()
                self.assertEqual(self.score(i), 'regression')
                self.assertFalse(self.cases[i]['wire_issues'])

    def test_arcana_sender_reports_must_agree_with_wire(self):
        report = self.arcana_report()
        self.specs = summary.report_specs(report)
        self.cases = report['cases']
        for i, before, after in ((0, '"unavailable": 2', '"unavailable": 0'),
                                 (1, '"verified": 2', '"verified": 1'),
                                 (3, '"forward_missing": 0', '"forward_missing": 1'),
                                 (8, 'sseq=189', 'sseq=188'), (9, 'dm=1/1/0/1', 'dm=1/1/1/1'),
                                 (12, 'dm_forward=0', 'dm_forward=1'), (15, 'echo=ok', 'echo=bad')):
            with self.subTest(case=i):
                case = self.cases[i]
                self.assertEqual(self.score(i), 'extensions')
                case['sender_stdout'] = case['sender_stdout'].replace(before, after)
                self.assertEqual(self.score(i), 'regression')

    def test_stable_requires_exactly_one_of_each_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            options = ('--require', 'stable')
            (directory / 'pinned.json').write_text(json.dumps(self.report))
            self.assertEqual(self.run_summary(directory, *options), 2)
            light = self.light_report()
            (directory / 'light.json').write_text(json.dumps(light))
            self.assertEqual(self.run_summary(directory, *options), 2)
            (directory / 'stamplite.json').write_text(json.dumps(self.stamplite_report()))
            self.assertEqual(self.run_summary(directory, *options), 0)
            totals = json.loads((directory / 'index.json').read_text())['totals']
            self.assertEqual(totals['attempted_cases'], 32)
            self.assertEqual(totals['verdicts']['base'], 24)
            (directory / 'duplicate.json').write_text(json.dumps(light))
            self.assertEqual(self.run_summary(directory, *options), 2)

    def test_stamplite_role_and_mode_coverage(self):
        report = self.stamplite_report()
        self.assertEqual(len(summary.report_specs(report)), 12)
        self.assertEqual(sum(c['sender_auth'] for c in report['cases']), 8)
        self.assertTrue(all(c['sender_auth'] for c in report['cases'] if c['reflector'] == 'stamplite'))
        for change in (dict(sender_clock='PTP'), dict(stateful=True), dict(ip='::1'), dict(sender_auth=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                mutated = copy.deepcopy(report)
                mutated['cases'][0].update(change)
                summary.report_specs(mutated)

    def test_stamplite_json_must_match_reply_identities(self):
        report = self.stamplite_report()
        spec = summary.report_specs(report)[6]
        original = report['cases'][6]
        lines = original['sender_artifacts']['json'].splitlines()
        for output, verdict in [
                ('', 'infrastructure-error'), ('{', 'infrastructure-error'),
                ('\n'.join([lines[0]] * 2), 'regression'),
                (lines[0] + '\n' + lines[1].replace('received_auth', 'received_unauth'), 'regression'),
                (lines[0] + '\n' + json.dumps(dict(json.loads(lines[1]), ssid=99)), 'regression')]:
            with self.subTest(output=output):
                case = dict(original, sender_artifacts={'json': output})
                decoded = apps.examine(case, case)
                self.assertEqual(summary.evaluate(case, spec, decoded, [])[0], verdict)

    def test_stamplite_clock_sequence_and_authentication(self):
        report = self.stamplite_report()
        specs = summary.report_specs(report)
        # Open PTP requests to stamp-suite and authenticated NTP replies from StampLite.
        for i, record, offset in ((4, 0, 12), (4, 1, 12), (5, 1, 3), (0, 1, 96)):
            with self.subTest(case=i, record=record, offset=offset):
                case = copy.deepcopy(report['cases'][i])
                packet = case['wire'][record]
                data = bytearray.fromhex(packet['hex'])
                data[offset] ^= 0x40
                packet['hex'] = data.hex()
                decoded = apps.examine(case, case)
                self.assertEqual(summary.evaluate(case, specs[i], decoded, [])[0], 'regression')

    def test_light_requires_both_roles_and_families(self):
        profile, _, _ = apps.pinned_profile('light')
        self.assertEqual(len(apps.light_cases(profile)), 8)
        profile['cases'].pop()
        with self.assertRaises(ValueError):
            apps.light_cases(profile)
        report = self.light_report()
        report['cases'][0]['ip'] = '::1'
        with self.assertRaises(ValueError):
            summary.report_specs(report)

    def test_light_sender_success_needs_each_sequence(self):
        report = self.light_report()
        for case, spec in zip(report['cases'], summary.report_specs(report)):
            if case['sender'] == 'stamp':
                continue
            with self.subTest(peer=case['sender'], ip=case['ip']):
                if case['sender'] == 'twampy':
                    case['sender_stdout'] = case['sender_stdout'].replace('sseq=1', 'sseq=0')
                else:
                    case['sender_stdout'] = 'Snd#,Rcv#,LOST\n0,0,0\n1,1,1\n2,2,0\n'
                decoded = apps.examine(case, case)
                self.assertEqual(case['accepted'], 1)
                self.assertEqual(summary.evaluate(case, spec, decoded, [])[0], 'regression')

    def test_full_matrix_coverage(self):
        configs = list(apps.matrix('full'))
        self.assertEqual(len(configs), 2154)
        cases = [dict(config, id=i, sender_command=['sender'], sender_exit=0, sender_stdout='',
                      sender_stderr='', reflector_command=['reflector'], reflector_exit=-9,
                      reflector_log='', wire=[]) for i, config in enumerate(configs)]
        report = dict(suite='full', cases=cases, expected=len(cases), completed_utc='end',
                      binary_sha256={str(i): 'b'*64 for i in range(5)},
                      peer_revisions={k: v['revision'] for k, v in apps.peer_pins('full').items()})
        self.assertEqual(summary.report_specs(report, require_full=True), [None]*len(cases))
        cases[-1].pop('reflector_log')
        with self.assertRaises(ValueError):
            summary.report_specs(report, require_full=True)
        cases.pop()
        report['expected'] -= 1
        with self.assertRaises(ValueError):
            summary.report_specs(report, require_full=True)

    def test_case_archive_survives_interrupted_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / 'report.json'
            records = Path(tmp) / 'cases'
            command = ['interop_apps.py', '--suite', 'smoke', '--report', str(report),
                       '--case-dir', str(records), '--stamp', '/missing', '--tea', '/missing']
            result = dict(id=0, outcome='no-reply', wire=[], sender_stdout='captured')
            with patch.object(sys, 'argv', command), patch.object(
                    apps, 'run_case', side_effect=[result, KeyboardInterrupt()]):
                with self.assertRaises(KeyboardInterrupt):
                    apps.main()
            self.assertEqual(json.loads((records / '0000.json').read_text()), result)
            self.assertNotIn('completed_utc', json.loads(report.read_text()))
            self.assertEqual(self.run_summary(report.parent, '--require', 'stable'), 2)

    @patch.object(apps.subprocess, 'check_output')
    def test_checkout_must_be_clean_and_pinned(self, git):
        revision = self.report['peer_revisions']['tea']
        git.side_effect = [revision, '', revision, ' M Cargo.toml', 'a'*40]
        self.assertEqual(apps.verify_checkout(Path('.'), revision), revision)
        for _ in range(2):
            with self.assertRaises(ValueError):
                apps.verify_checkout(Path('.'), revision)


if __name__ == '__main__':
    unittest.main()
