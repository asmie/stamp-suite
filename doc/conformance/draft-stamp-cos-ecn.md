# draft-ietf-bpm-stamp-cos-ecn conformance

CoS and ECN requirements, implementation and tests.

Revision frozen: draft-ietf-bpm-stamp-cos-ecn-00, 16 November 2026.
Source: [draft-ietf-bpm-stamp-cos-ecn-00](https://www.ietf.org/archive/id/draft-ietf-bpm-stamp-cos-ecn-00.txt).

Summary: 31 clauses: 19 Compliant, 3 Partial, 0 Gap, 9 N-A, 0 Excluded.

## Scope

This matrix covers the default `--cos-profile draft` behavior under BPM
revision -00, an Internet-Draft that replaces
IPPM revision -02. The wire layout and congestion-response requirements are
unchanged, but section 3.2 changes DSCP fallback selection and ECN capability
reporting, and this implementation follows BPM -00 on both. An empty DSCP
policy still answers CoS requests, on the Default PHB with RPD=01 and C (see
[empty policy](#empty-policy)); a restricted policy needs a backend that can
apply the marking. The changed clauses are paraphrased below and keep their
earlier row IDs. Operator SHOULDs are listed separately from endpoint
behavior. See [successor changes](#bpm-00-successor-changes).

The supported profile includes the reflector's DSCP and ECN admission policy
(`--allowed-dscp`, `--allowed-dscp-for`, `--allowed-ecn`) and the sender's
AIMD rate response to CE marks. The sender reads reverse-path ECN from IP
metadata on Linux, macOS, FreeBSD and Windows. When reverse metadata is
unavailable the sender can still use EC2 feedback in the reflected CoS TLV.
Windows senders request [nonzero probe DSCP](../usage.md#cos-profiles)
through qWAVE. Reflectors verify the selected DSCP for each destination
through qWAVE and apply ECN using separate
[Winsock ECN control messages](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ecn).
Only unrestricted draft replies can proceed under system DSCP policy
with RPD=01. macOS sets a sticky socket option and reads
it back. Linux marks each message with ancillary data. Readback does not prove delivery or detect downstream
remarking, so deployments still need packet captures.

## Clauses

| ID | Clause | Level | Role | Status | Evidence |
|---|---|---|---|---|---|
| cos-ecn-3.1-1 | "The STAMP Session-Sender MAY include a CoS TLV in the STAMP test packet" | MAY | Sender | Compliant | `src/configuration.rs::Configuration::cos`, `src/configuration.rs::Configuration::dscp`. `src/sender.rs::run_sender_with_output` adds the CoS TLV only with `--cos`. |
| cos-ecn-3.1-2 | "CoS (Class of Service) Type: one-octet field; the value MUST be set to 4" | MUST | Both | Compliant | The type is 4 and value length is 4. Tests: `tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire`, `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` check request/reply bytes in both families and all key modes. |
| cos-ecn-3.1-3 | "a Session-Sender MUST set the value of the RPD field to 0b00 on transmission" | MUST | Sender | Compliant | `ClassOfServiceTlv::new` (`src/tlv/typed/cos.rs`) sets RPD to 0; `test_cos_tlv_new` (`src/tlv/typed/cos.rs`). Wire tests: `tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire`, `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` check originated RPD/RPE/reserved bits and normalization of dirty received fields on processed replies. |
| cos-ecn-3.1-4 | "a Session-Sender MUST set the value of the RPE field to 0b00 on transmission" | MUST | Sender | Compliant | `ClassOfServiceTlv::new` (`src/tlv/typed/cos.rs`) sets RPE to 0; `test_cos_tlv_new` (`src/tlv/typed/cos.rs`). Wire tests: `tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire`, `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` check originated RPD/RPE/reserved bits and normalization of dirty received fields on processed replies. |
| cos-ecn-3.1-5 | "Reserved: twelve-bit field; MUST be zeroed on transmission and ignored on receipt" | MUST | Both | Compliant | `encode_value` and `decode_value` (`src/tlv/typed/cos.rs`); the reflector zeroes the bits in `update_cos_value_in_place` (`src/tlv/list/processing.rs`). Tests: `test_cos_tlv_wire_format_boundary_values` (`src/tlv/typed/cos.rs`), `test_cos_reserved_bits_are_zeroed` (`src/receiver/tests.rs`). Wire tests: `tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire`, `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` check originated RPD/RPE/reserved bits and normalization of dirty received fields on processed replies. |
| cos-ecn-3.2-1 | "A STAMP Session-Reflector that receives a test packet with the CoS TLV MUST include the CoS TLV in the reflected test packet" | MUST | Reflector | Compliant | Received processable CoS TLVs remain present with the original length. Test: `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` checks every copy, including global/destination admission rejection and interleaved ordinary traffic. |
| cos-ecn-3.2-2 | "The Session-Reflector MUST copy the value of the DSCP and ECN fields of the IP header of the received STAMP test packet into the DSCP2 and EC2 fields" | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` passes the received DSCP and ECN to `src/tlv/list/processing.rs::update_cos_value_in_place`. `test_cos_tlv_draft_figure_cross_vector` (`src/tlv/typed/cos.rs`) checks bytes computed by hand from the draft's Figure 1. Wire test: `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` checks ingress fields, admitted/policy-refused reply markings and RPD/RPE on every copy; capability-failure coverage remains injected. |
| cos-ecn-3.2-3 | "The Session-Reflector MUST verify whether the use of the value of the DSCP1 field is permitted in the reflected test packet" | MUST | Reflector | Compliant | `CosAdmissionPolicy` (`src/cos_policy.rs`), applied in `src/receiver/mod.rs::apply_semantic_tlv_processing` against the reply destination. `cos_tlv_destination_scoped_policy_decides_per_peer` (`tests/tlv_flag_semantics.rs`). See [admission policy](#admission-policy). Wire test: `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` checks ingress fields, admitted/policy-refused reply markings and RPD/RPE on every copy; capability-failure coverage remains injected. |
| cos-ecn-3.2-4 | When DSCP1 is permitted, use it in the reply IP header and set RPD=00. | MUST | Reflector | Compliant | `Transmission::send_next_with_marking` (`src/receiver/transmit.rs`) and `send_datagram` (`src/receiver/transmit/datagram.rs`), `tests/burst_transmission_test.rs`. See [per-copy CoS](#per-copy-cos). Wire test: `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` checks ingress fields, admitted/policy-refused reply markings and RPD/RPE on every copy; capability-failure coverage remains injected. |
| cos-ecn-3.2-5 | If DSCP1 is refused, use received DSCP2 as the fallback only when local policy permits it, with RPD=01. | MUST | Reflector | Compliant | `src/cos_policy.rs::DscpSet::select` checks both candidates against the effective destination set. `src/receiver/cos.rs::CosReplyPolicy` retains both primary and original-source policies for retries. Tests: `src/cos_policy.rs::selection_tests::dscp_selection_exhausts_candidate_pairs_and_policy_boundaries`, `src/receiver/transmit/dscp_tests.rs::dscp_route_retry_reselects_policy_and_sets_c_only_for_a_third_value`, `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy`. |
| cos-ecn-3.2-6 | "The Session-Reflector MUST set the ECN value in the IP header of the reflected STAMP test packet to the value of the EC1 field, if it is permitted and capable to do so" | MUST | Reflector | Compliant | `CosAdmissionPolicy` (`src/cos_policy.rs`) applies `--allowed-ecn`; a refused value forces Not-ECT and RPE 0b10. `cos_tlv_refused_ecn_forces_not_ect` (`tests/tlv_flag_semantics.rs`), `tests/burst_transmission_test.rs`. Wire test: `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` checks ingress fields, admitted/policy-refused reply markings and RPD/RPE on every copy; capability-failure coverage remains injected. |
| cos-ecn-3.2-7 | "If the Session-Reflector is able to set the ECN value ... to the EC1 value, it MUST then set the RPE field ... to the value 0b11" | MUST | Reflector | Compliant | `Transmission::send_next_with_marking` (`src/receiver/transmit.rs`) and `send_datagram` (`src/receiver/transmit/datagram.rs`), `tests/burst_transmission_test.rs`. See [per-copy CoS](#per-copy-cos). Wire test: `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy` checks ingress fields, admitted/policy-refused reply markings and RPD/RPE on every copy; capability-failure coverage remains injected. |
| cos-ecn-3.2-8 | If EC1 cannot be applied but Not-ECT can, use Not-ECT in the reply IP header and report RPE=10. | MUST | Reflector | Compliant | `cos_unable_fallback_tos` and `set_cos_policy_rejected` (`src/receiver/reply_bytes.rs`), `cos_failure_uses_zero_ecn_fallback_and_resigns` (`src/receiver/transmit/tests.rs`). See [marking fallback](#marking-fallback). |
| cos-ecn-3.2-9 | Report RPE=01 when neither EC1 nor Not-ECT can be applied. | MUST | Reflector | Compliant | `src/receiver/reply_bytes.rs::set_cos_marking_unavailable` sets RPE=01 and preserves independent C. Tests in `src/receiver/transmit/tests.rs`: `unavailable_ecn_sets_rpe01_on_every_copy_and_preserves_routing_and_signatures`, `unavailable_ecn_preserves_independent_c_in_signed_bursts`, `failed_not_ect_request_needs_no_identical_marking_retry`, `cos_unavailable_preserves_opaque_echoes_and_received_fields`. These inject capability failure across burst copies and key/family combinations. `src/receiver/transmit/dscp_tests.rs::ecn_only_backend_retries_not_ect_once_and_caches_unavailable_per_burst` checks the ECN-only fallback. See [marking fallback](#marking-fallback). |
| cos-ecn-3.2-10 | If policy permits neither requested nor received DSCP, choose a locally permitted DSCP and report RPD=01 with C set. | MUST | Reflector | Compliant | Select the lowest admitted value, preserving observed DSCP2/EC2. An empty set selects the Default PHB (DSCP 0) and still answers; restricted sets cannot fall through to unmarked sends. See [empty policy](#empty-policy). Tests: `src/cos_policy.rs::selection_tests::empty_set_answers_on_the_default_dscp_as_a_third_value`, `src/receiver/transmit/dscp_tests.rs::empty_dscp_and_ecn_policy_answers_cos_on_default_marking`, `src/receiver/transmit/dscp_tests.rs::dscp_admission_marks_signed_bursts_and_counts_only_successful_third_values`, `src/receiver/transmit/dscp_tests.rs::dscp_marking_retry_never_uses_forbidden_received_value_or_unmarked_restricted_send`, `src/receiver/transmit/dscp_tests.rs::windows_reflector_marks_permitted_ecn_and_suppresses_restricted_dscp`, `tests/cos_ecn_wire_test.rs::empty_dscp_and_ecn_policy_answers_cos_on_default_marking`, `tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy`. See [admission policy](#admission-policy). |
| cos-ecn-3.4-1 | Observe EC2 and be capable of reducing the sending rate on CE [multiple CoS packets within an RTT with ECT0 or ECT1] | MUST | Sender | Compliant | `src/sender/validate.rs::validate_reflected_tlvs`, `src/sender.rs::process_response`, `CongestionState::on_ce` (`src/sender/congestion.rs`). `test_process_response_forward_path_ce_backs_off_congestion_controller` (`src/sender/tests.rs`). See [sender rate response](#sender-rate-response). Binary test: `tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire` verifies automatic ECT0/ECT1 controller activation and a CE backoff with independent peer signatures. |
| cos-ecn-3.4-2 | Observe reflected IP ECN and be capable of reducing the sending rate on CE [ECT0 or ECT1 in EC1] | MUST | Sender | Partial | `AimdController` (`src/rate_control.rs`). Tests: `test_process_response_forward_path_ce_backs_off_congestion_controller`, `test_process_response_reverse_path_ce_backs_off_congestion_controller` (`src/sender/tests.rs`). The independent peer in `tests/sender_measurement_test.rs::sender_cos_marks_probes_and_observes_reverse_ecn_on_the_wire` checks both directions on Linux, macOS and FreeBSD. Windows uses `src/net_policy/winsock_ecn.rs`. The native test `reply_ecn_changes_per_datagram_on_one_socket` covers ECT and Not-ECT. A real Windows reverse CE path remains unverified. |
| cos-ecn-3.4-3 | Observe reflected IP ECN and be capable of adjusting future Reflected Test Packet Control parameters on CE [CoS TLV with Type 12] | MUST | Sender | Partial | CE returns Type 12 to one unpadded reply. When complete feedback permits another burst, normal sends and Access Report retries use the current AIMD interval scale. See `src/sender/run/admission_tests.rs::type12_growth_requires_distinct_signed_copies_and_restarts_after_c_or_ce`, `test_wait_phase_retransmit_still_carries_scaled_control_tlv` and `ce_backoff_paces_zero_interval_bursts_but_preserves_control_only_zero` (`src/sender/tests.rs`). Windows reverse CE and the resulting change to the next Type 12 request still need in-path verification. |
| cos-ecn-3.4-4 | Congestion response must be consistent with RFC 3168 and RFC 9330. | MUST | Sender | Partial | `src/sender/congestion.rs` groups ECT(0) feedback from probes already in flight. `src/rate_control.rs::AimdController` applies the same backoff to CE and expired first-reply deadlines for ECT(0). Classic fairness and scalable L4S behavior remain open. See [response limits](#response-limits); full consistency evidence remains open. |
| cos-ecn-3.4-5 | Enable congestion response except for controlled measurements agreed with network operators. | MUST | Sender | Compliant | `src/sender/run.rs::SenderRun::open` enables AIMD for CoS ECT0/ECT1 without a disable override. Test: `tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire` invokes the binary in both families and all key modes, captures the originated CoS and verifies controller presence plus a backoff on signed forward CE. Default/no-CoS and CoS Not-ECT/CE inputs are negative controls. This establishes enablement/capability; controller consistency remains Partial below. |
| cos-ecn-3.4-6 | For controlled measurements, limit rate and duration, including reflected traffic, and prevent impact outside the test. | SHOULD | Operator | N-A | Operator responsibility; [operator guidance](../usage.md#ecn-deployment-and-interpretation) maps duration/count, send delay and reflector caps. No controlled-measurement override is implemented. |
| cos-ecn-4.1-1 | Both peers should support the extended CoS TLV. | SHOULD | Both | Compliant | `src/tlv/typed/cos.rs::ClassOfServiceTlv`; [deployment guidance](../usage.md#ecn-deployment-and-interpretation) requires checking peer support and on-wire behavior. |
| cos-ecn-4.1-2 | Detect legacy reverse-path support from RPE and limit analysis accordingly. | SHOULD | Sender | Compliant | `src/sender/ecn.rs::EcnSummary` retains RPE and reports legacy/unconfirmed reverse comparisons as unknown, including peers that zero EC1. C, request mismatch, refusal and missing IP metadata also gate reverse analysis. Tests: `src/sender/ecn/tests.rs::ecn_unknown_reasons_are_exclusive_and_do_not_fabricate_transitions`, `src/sender/ecn/tests.rs::ecn_forward_baseline_is_local_marking_and_reverse_pairs_stay_per_reply`, `src/sender/run/admission_tests.rs::ecn_reporting_counts_only_admitted_distinct_copies`. See [directional diagnostics](../measurements.md#directional-ecn-diagnostics). Controlled Linux rewrite evidence: `tests/ecn_path_test.rs::kernel_rewrites_match_captured_packets_and_directional_reports` checks real endpoints, captures, policy refusal and subsequent CE changes (ignored locally; required in namespace CI). This limits analysis without claiming physical path localization or changing AIMD. |
| cos-ecn-4.1-3 | Verify reflector platform ECN setting/reporting capability. | SHOULD | Operator | N-A | [Deployment guidance](../usage.md#ecn-deployment-and-interpretation); Linux wire coverage: `tests/burst_transmission_test.rs`. Windows QoS support and native macOS capture evidence remain outside these tests. |
| cos-ecn-4.2-1 | Understand and document local DSCP/ECN policies. | SHOULD | Operator | N-A | [CoS policy](../usage.md#cos-and-location-policy) documents global, destination-scoped and ECN admission. |
| cos-ecn-4.2-2 | Coordinate ECN handling across administrative domains. | SHOULD | Operator | N-A | [Deployment guidance](../usage.md#ecn-deployment-and-interpretation). |
| cos-ecn-4.3-1 | Collect and analyze EC2, reflected IP ECN and RPE. | SHOULD | Operator | N-A | [Deployment guidance](../usage.md#ecn-deployment-and-interpretation) requires capture alongside current aggregate CE statistics; dedicated field output remains follow-up work. |
| cos-ecn-4.4-1 | Examine EC2/RPE and reflected IP ECN together when troubleshooting. | SHOULD | Operator | N-A | [Deployment guidance](../usage.md#ecn-deployment-and-interpretation) distinguishes policy rejection, platform inability and network remarking. |
| cos-ecn-4.5-1 | Bound automated measurement traffic and obey congestion response requirements. | SHOULD | Operator | N-A | [Deployment guidance](../usage.md#ecn-deployment-and-interpretation), including Type 12 rate/volume caps. |
| cos-ecn-4.6-1 | Verify interoperability and reverse ECN support before relying on bidirectional results. | SHOULD | Operator | N-A | [Deployment guidance](../usage.md#ecn-deployment-and-interpretation); absence of reverse metadata is explicitly a platform limit. |
| cos-ecn-6-1 | Consider HMAC TLVs and dynamic destination ports to mitigate CoS tampering or identification. | Descriptive | Operator | N-A | [ECN security](../security.md#ecn-measurement-integrity) maps existing key/TLV verification and port options; port choice does not authenticate traffic. |

## Notes

### BPM 00 successor changes

BPM -00 replaced the [IPPM -02 draft](https://www.ietf.org/archive/id/draft-ietf-ippm-stamp-cos-ecn-02.txt)
on 16 November 2026. Sections 1 to 6 change DSCP fallback, ECN inability
signaling and its legacy-interoperability text, and cite RFC 10052 instead of
the Type 12 draft. The Type 4 layout and the section 3.4 congestion
requirements are unchanged.

DSCP fallback admits received DSCP2 before using it. If neither requested nor
received DSCP is allowed, it selects the lowest permitted value and sets RPD=01
and C. DSCP2 remains the ingress observation. An empty allowed set uses the
Default PHB (DSCP 0) as that value. A backend that cannot enforce a restricted
set suppresses the reply instead of sending with an unknown DSCP.

The reflector reports RPE=01 when it can apply neither EC1 nor Not-ECT, and
keeps C if it is set for another reason. Sender diagnostics count this as
`reflector_marking_unavailable` and do not infer reverse bleaching or CE from
it.
`src/sender/run/admission_tests.rs::ecn_reporting_counts_only_admitted_distinct_copies`
checks independently signed replies, duplicate admission and serialized fields.

The DSCP wire tests cover admitted DSCP2 and third-value fallback in both
address families and open, keyed-open and authenticated modes. The
congestion-controller and platform rows stay Partial. The standards monitor
only shows that this revision is still the current one.

### Reviewed wire and enablement evidence (10 November 2026)

`tests/cos_ecn_wire_test.rs::reflector_cos_bytes_and_wire_markings_follow_ingress_and_admission_policy`
uses independent packet bytes and Linux receive metadata in IPv4/IPv6 and
open/keyed-open/authenticated modes. It checks observed DSCP2/EC2 against IP
headers set separately from the TLV, global/scoped DSCP admission, ECN refusal,
all ECN codepoints, twelve-bit Reserved normalization, and final markings and
signatures on every burst copy. An interleaved ordinary reply retains its own
marking. A genuine RFC-only zero-reserved request also verifies the extended
reflector's RPE response. The [RFC profile](rfc8972.md#cos-format-profiles)
reserves all sixteen bits and has its own wire tests.

`tests/sender_measurement_test.rs::sender_cos_fields_and_automatic_ect_response_reach_the_wire`
captures the originated Type, Length, RPD, RPE and Reserved values, checks that
CoS with ECT0 or ECT1 turns the controller on, and checks a backoff on a
separately signed forward CE report. Default, no-CoS and non-ECT inputs are
negative controls. This shows the response can be enabled and works; the
controller-consistency and reverse-metadata rows stay Partial. The Linux wire
checks do not cover hardware, native platforms, downstream remarking or real
platform failures; marking failures are tested by injection.

On Windows, the sender resolves `WSARecvMsg` once per connected socket and
requests `IP_RECVECN` or `IPV6_RECVECN` for the peer's wire family.
`winsock_ecn_accepts_only_complete_matching_codepoints` checks all four
values and rejects truncated, mismatched and out-of-range records.
[Winsock ECN](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ecn)
allows applications to send ECT and Not-ECT but rejects an explicit CE send.
The sender uses `WSASendMsg` to mark probes with the three permitted values.
`winsock_probe_marks_reach_the_peer_before_forward_comparison` checks IPv4
and IPv6 peer metadata, and `winsock_probe_fallback_is_bounded_and_keeps_the_baseline_unknown`
checks injected failures before the first send. Loopback cannot establish
in-path CE behavior.

`src/net_policy/qwave.rs::qwave_keeps_one_verified_flow_until_the_last_schedule_exits`
and `src/net_policy/qwave.rs::qwave_discards_denied_unreadable_or_remarked_flows_before_fallback`
use injected results to verify the unshifted DSCP, readback and cleanup.
The [optional native checks](../releasing.md#windows-runtime-gate) require
a real route and permission to set DSCP. Native readback and external wire
capture remain unverified.
`missing_reply_metadata_keeps_forward_ce` checks the independent forward
response when the receive extension is unavailable.

### Admission policy

`--allowed-dscp` sets the DSCP values permitted on processed CoS replies, and
`--allowed-dscp-for PREFIX/LEN=SPEC` overrides it for reply destinations in a
prefix (the longest matching prefix wins). `--allowed-ecn` does the same for
EC1. `DscpSet::select` (`src/cos_policy.rs`) takes DSCP1 if permitted, then
DSCP2, then the lowest permitted value; an empty set gives DSCP 0 (see
[empty policy](#empty-policy)). The reply keeps the effective DSCP sets for
both the primary destination and the original sender, so a return-path retry
selects the marking and C again before signing. C set for other reasons is
kept. Replies without CoS and opaque integrity-failure echoes are not subject
to this policy. The `cos_dscp_fallback` counter counts replies sent with a
third value; failed attempts and discarded replies are not counted.

### Empty policy

`--allowed-dscp none` (or an empty `--allowed-dscp-for` rule) admits no DSCP
for CoS replies, and `--allowed-ecn none` admits no EC1. Neither document lets
a reflector withhold the reply for a valid CoS request because of local
policy. RFC 8762 §4.3: "If the base STAMP-Test packet is validated, the
Session-Reflector that supports this specification prepares and transmits
the reflected test packet". RFC 8972 §4.4 and BPM -00 §3.2: "A STAMP
Session-Reflector that receives a test packet with the CoS TLV MUST include
the CoS TLV in the reflected test packet." The only policy outcomes in §3.2
are DSCP1, DSCP2 or "a value permitted by local policy", the last with
"RPD to 0b01, and set the Conformant Reflected Packet flag ... to 1".

An empty set leaves no permitted value, so the reflector uses the Default
PHB, DSCP 0. RFC 2474 §4.1: "A 'default' PHB MUST be available in a DS-compliant
node" and "The RECOMMENDED codepoint for the Default PHB is the bit pattern
'000000'". It is also the marking of the reflector's ordinary replies, which
the CoS policy does not govern. The reply reports RPD=01 and C, so the sender
analyzes only the forward direction. A refused EC1 follows §3.2's "unable to
set the ECN value ... to the EC1 value, but is able to use the value 0b00":
Not-ECT and RPE=10.

A restricted set, including `none`, still suppresses the reply when the
backend cannot enforce DSCP, because the DSCP actually sent is then
unknown (see [marking fallback](#marking-fallback)). The drop is counted as
`cos_policy`.

`tests/cos_ecn_wire_test.rs::empty_dscp_and_ecn_policy_answers_cos_on_default_marking`
checks the captured reply bytes and IP marking of every burst copy in both
families and all key modes.

### Per-copy CoS

`Transmission::send_next_with_marking` (`src/receiver/transmit.rs`) applies the admitted
CoS value to every reply copy. On Linux, `send_datagram`
(`src/receiver/transmit/datagram.rs`) sets IP_TOS or IPV6_TCLASS per message.
Other Unix platforms set and read back the socket option just before their
single sending task transmits. Windows uses `WSASendMsg` with `IP_ECN` or
`IPV6_ECN` for each marked reply. `tests/burst_transmission_test.rs`
checks that on-wire CoS stays correct when a request with a different CoS
arrives between copies.

### Marking fallback

Only an error from applying the marking option triggers the CoS fallback. A
routing, queue, MTU or datagram failure does not show that marking failed and
does not change RPD, RPE or C. On non-Linux Unix, the sole send owner sets and
reads back the sticky ToS byte; failures or ignored values invalidate its
cache. Linux carries ToS in ancillary data for each datagram; a failed
`sendmsg` cannot identify which ancillary option failed, so it is handled as
a datagram failure, without inventing CoS evidence.

On Unix, after a marking error the reflector retries with Not-ECT. It uses the
received DSCP only if admitted, and otherwise keeps an admitted DSCP1 or the
selected third value. If the first attempt already used the fallback byte, it
is not repeated. If marking still fails, a reply under an unrestricted DSCP
policy is sent without marking and reports RPE=01; under a restricted policy
it is suppressed, since an unknown DSCP cannot be assumed permitted. Each
attempt is timestamped and signed again, and only a complete send advances
counters. Routing, source pinning and MTU policy are unaffected. A fallback to
the original sender applies that sender's policy again; it removes only the C
that a failed third-value attempt set.

Windows rechecks the selected DSCP on every send attempt. If qWAVE cannot
confirm DSCP1, the reflector can try an admitted ingress DSCP. A restricted
policy suppresses the reply if the selected DSCP cannot be confirmed.
Only an unrestricted draft policy allows system DSCP with RPD=01.
The reflector selects RPE=11 for admitted Not-ECT or ECT and RPE=10 with
Not-ECT for CE or a policy refusal. Only `WSAENOPROTOOPT` and
`WSAEOPNOTSUPP` trigger ECN retries. Failure to apply Not-ECT leads to
RPE=01. Remaining copies to the same target reuse that ECN result. An
ordinary reply first clears any flow on its socket.

Injected flow tests in `src/net_policy/qwave.rs` check reuse and cleanup.
`src/receiver/transmit/dscp_tests.rs::qwave_reply_signs_only_verified_selections_and_rechecks_route_policy`
checks alternate destinations and ingress fallback.
`qwave_reply_keeps_verified_dscp_through_winsock_ecn_failures` verifies
signed copies in both profiles. `qwave_cleanup_failure_blocks_ordinary_and_unrestricted_replies`
checks that an uncertain flow cannot affect the next datagram.

Tests in `src/receiver/transmit/tests.rs` cover setter and readback failures,
values the OS ignores, cache invalidation, datagram versus option failures,
opaque echoes, every burst copy, IPv4 and IPv6, and both authentication modes.
`cos_failure_uses_zero_ecn_fallback_and_resigns` checks successful fallback;
`unavailable_ecn_sets_rpe01_on_every_copy_and_preserves_routing_and_signatures`
checks final RPE=01 and both HMACs. These are injected capability failures.
`windows_reflector_marks_permitted_ecn_and_suppresses_restricted_dscp`
checks native IPv4 and IPv6 reply metadata and signed CoS fields on Windows
with qWAVE deliberately bypassed.
`windows_sender_sends_ordinary_replies_without_marking` covers ordinary UDP.
`tests/burst_transmission_test.rs` supplies Linux wire marking evidence.
These tests do not establish another implementation's interpretation of RPE=01.

### Native reflector qualification

`tests/cos_ecn_wire_test/lab.rs::native_reflector_peer_loopback_control`
runs the same authenticated two-port exchange against Linux IPv4 and IPv6
reflectors in both profiles. The opt-in
`tests/cos_ecn_wire_test/lab.rs::native_reflector_wire` checks the remote
reflector's EC2 and RPE against expected forward marking and the peer's
received traffic class against expected reverse marking. It also checks
the DSCP policy, per-copy signatures and ordinary replies after a burst.
See the [lab procedure](../releasing.md#native-reflector-wire-test).
Linux control runs leave native Windows and macOS results open.

### Native sender qualification

`tests/sender_measurement_test/lab.rs::native_sender_loopback_control`
checks both profiles on a clean path and originates reverse CE and Not-ECT
at the Linux peer for draft controls. The [paired lab tests](../releasing.md#native-sender-wire-test)
`native_sender_wire` and `native_sender_peer` use a separate path device
for directional marking. The peer checks the second authenticated Type 12
request and the sender checks the transition counts, CE observations and
controller interval. A peer pass alone cannot establish reverse reception.
Native Windows results and sustained congestion response remain open.

### Sender rate response

`validate_reflected_tlvs` reports forward-path CE only from a usable reflected
CoS TLV that passes the U, M, I and HMAC checks. `process_response` applies
`CongestionState::on_ce` after Micro-session ID and SSID admission, so a
rejected reply changes no rate state (`mismatched_ssid_preserves_measurement_and_control_state`
in `src/sender/tests.rs`). The sender enables
AIMD pacing when `--cos` is set with ECT0 or ECT1 (`--ecn 2` or `--ecn 1`);
`--ecn-backoff-factor`, `--ecn-max-delay` and `--ecn-recovery-step` tune it.
Reverse-path ECN comes from IP metadata outside STAMP HMAC coverage.

For ECT(0), [RFC 3168 §5](https://www.rfc-editor.org/rfc/rfc3168.html#section-5)
motivates grouping indications of congestion within one flight.
`src/sender/congestion.rs` uses each target's monotonic send and receive
times. The first CE or first-reply timeout covers all probes sent through
the instant the sender processes that signal. Additional marks on those
probes contribute to `ce_replies` without moving the boundary or increasing
the interval again. A probe sent after that response can trigger a new
backoff. Each mark still reaches the independent Type 12 feedback checks.

With a nonzero `--timeout`, an expected first reply arriving at or after
the deadline is late. Each timeout sweep checks the newest expired send
time against the same boundary as CE. The sender counts all expired probes
as lost and applies at most one backoff, without adding CE observations.
An evicted probe, an unfinished wait at shutdown or a request for no
reply (Return Path control code 0 or Type 12 count 0) cannot trigger
timeout backoff. Missing extra Type 12 copies affect burst growth separately.

**Measured interval.** With timed expiry enabled, each ECT(0) session
keeps one bit for each of the last 64 probe outcomes in observation order.
The timeout fraction `p` uses only the outcomes available so far.
Grouped expirations update the estimate even when the flight already
triggered backoff. A timely admitted base reply contributes one success
and one local monotonic RTT sample, including when CoS is missing or CE
is present. Duplicates, late replies and extra copies contribute neither.

The first sample initializes the smoothed RTT. Later samples have weight
1/8, using the smoothing rule in [RFC 6298 §2](https://www.rfc-editor.org/rfc/rfc6298.html#section-2).
The sender keeps its configured timeout. At an admitted CE or timeout
decision, `src/sender/congestion.rs::PathEstimate` computes
`smoothed RTT × sqrt(p)`, rounded up to nanoseconds. Without a sample
or at zero loss this term is zero. The sender takes the larger of that
term and the configured multiplicative backoff before applying the cap.
The square-root rule is a local heuristic. It approximates a target of
`1 / sqrt(p)` probes per RTT at backoff. It uses probe timeouts, whereas
[TFRC](https://www.rfc-editor.org/rfc/rfc5348.html#section-3.1) uses
loss events and accounts for additional factors. No TCP throughput
guarantee follows from this calculation.

`src/sender/congestion.rs::recent_timeouts_roll_out_and_large_sweeps_saturate`
checks window turnover. `src/sender/congestion.rs::measured_backoff_counts_grouped_losses_and_caps_a_single_change`
checks smoothing and grouping. An independent signed peer in
`tests/sender_measurement_test.rs::classic_backoff_uses_first_reply_rtt_and_expired_probe_fraction`
checks the resulting interval with duplicates and later copies.

Recovery requires a timely first reply to a pending probe sent after
the previous rate decision. A new signal at the cap starts a fresh window
even though `backoffs_applied` stays unchanged. A recovery step never
suppresses a subsequent CE response. ECT(1) retains per-reply pacing.

Tests in `src/sender/congestion.rs` cover reordered feedback, timestamp
ties, deadlines and the cap. The signed burst in
`tests/sender_measurement_test.rs::classic_ecn_counts_signed_burst_marks_but_backs_off_once`
includes a duplicate and a clean copy between two marks.
`src/sender/run/admission_tests.rs::retained_late_and_additional_copies_require_the_original_echo`
covers late copies after timeout.
`src/sender/run/pending_tests.rs::classic_timeouts_share_the_ce_window_across_sweeps_and_sequence_wrap`
checks both pending indexes and mixed groups of expired probes.
`src/sender/run/admission_tests.rs::classic_reply_at_deadline_cannot_beat_the_timeout_sweep`
checks signed replies at the deadline and one nanosecond before it.
`tests/sender_measurement_test.rs::classic_timeout_delays_the_next_probe_and_counts_only_actual_losses`
checks a dropped request, the next send gap, recovery and final expiry.

### Response limits

The default factor doubles the interval before applying any ECT(0)
measured increase and the configured cap. The resulting interval also
scales future Type 12 intervals. A zero burst interval uses a 1 ms floor
before scaling while backed off.
Control-only requests keep their required zero interval. CE resets active
bursts to one unpadded reply. Response remains enabled for CoS ECT0/ECT1 and has no
controlled-measurement disable option.

Duration rounding cannot stall backoff below the cap: factors just above one
advance the stored interval by at least 1 ns. This is arithmetic progress,
not nanosecond wire-timing evidence. Tests:
`src/rate_control.rs::near_unity_backoff_makes_progress_until_the_cap`,
`src/rate_control.rs::every_ce_increases_the_interval_unless_capped` and
`tests/sender_measurement_test.rs::near_unity_ce_factors_do_not_stall_sender_backoff`.

The zero-gap burst floor uses the controller's backoff state, independently
of its scale factor. With a zero probe interval, a 1 ms cap or partial recovery
below 1 ms can leave the factor at one while still backed off. Tests:
`src/sender/tests.rs::zero_base_bursts_stay_paced_at_the_cap_and_during_partial_recovery`
and `src/sender/run/congestion_tests.rs::backed_off_zero_base_bursts_keep_the_floor_on_wire`
cover these transitions, full recovery, unchanged nonzero burst gaps and
independently verified probe bytes/signatures across both IP families and
all three key modes.

Scaling always uses the original draw and interval, avoiding accumulated
rounding error across small increases; each new probe resets that reference.
This is deadline arithmetic evidence, not sub-timer wire-accuracy evidence.
Backoff also extends the pending send deadline, scaling the existing Poisson draw
where applicable. Recovery does not shorten that wait, and the duration limit
still caps it. Deadline tests:
`src/sender/schedule/timeline_tests.rs::ce_extends_pending_deadline_and_recovery_cannot_shorten_it`,
`src/sender/schedule/timeline_tests.rs::ce_scales_the_existing_poisson_draw_without_resampling`,
`src/sender/schedule/timeline_tests.rs::small_backoff_steps_accumulate_against_the_original_poisson_draw`,
`src/sender/schedule/timeline_tests.rs::near_unity_controller_backoff_scales_each_new_draw_from_its_own_base`,
`src/sender/schedule/timeline_tests.rs::backoff_deadline_depends_on_peak_not_feedback_partition`,
`src/sender/schedule/timeline_tests.rs::duration_limit_still_clamps_a_backed_off_deadline`
and `tests/sender_measurement_test.rs::sender_applies_ce_backoff_to_the_already_scheduled_probe`.

Recovery requires one usable non-CE CoS observation and no observed reverse
CE. Missing, duplicate, skipped, malformed or integrity-unusable CoS leaves
the interval unchanged; a configured key requires a verified TLV HMAC for
recovery. Valid base-packet measurements remain available. CE still takes
precedence, including reverse IP CE when CoS is unusable. Tests:
`src/sender/tests.rs::congestion_recovery_requires_unambiguous_usable_cos` and
`tests/sender_measurement_test.rs::sender_holds_ecn_backoff_until_usable_non_ce_feedback_returns`.
This is feedback admission, not an assertion that an unobserved reverse path
is congestion-free or that non-CE proves the absence of bleaching.

The ECT(0) flight boundary still uses CE arrival or timeout detection.
The sender maintains no congestion window. Recovery subtracts a fixed
interval. The fixed timeout cannot distinguish packet loss from
delayed or filtered replies. [RFC 8085 §3.1.5](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.5)
calls for considering loss rate and response time. The
[Classic ECN bottleneck test](../testing-netns.md#classic-ecn-bottleneck)
(`tests/netns/congestion.rs::scenario_14_classic_ecn_bottleneck`) measures
short-term TCP throughput and checks directional CE and repeated timeout
backoff. A fixed timeout can span many RTTs and delay loss detection.
See the
[Type 12 review](draft-asymmetrical-pkts.md#udp-congestion-control) for
the effects of partial bursts, concurrent sessions and retries. In particular,
using ECT(1) does not establish compliance with the L4S architecture in
[RFC 9330 §4.3](https://www.rfc-editor.org/rfc/rfc9330.html#section-4.3).
[RFC 3168 §6.1.2](https://www.rfc-editor.org/rfc/rfc3168.html#section-6.1.2)
describes TCP congestion-window response, which this interval controller
cannot simply claim to implement. The new consistency row remains Partial
pending a scalable controller design and L4S coexistence tests. The unsupported reverse
metadata platforms likewise remain Partial for reverse response requirements.

### L4S qualification

[RFC 9331 §4.2](https://www.rfc-editor.org/rfc/rfc9331.html#section-4.2)
requires feedback on the extent of forward marking. A Type 12 burst can
repeat the same EC2 many times. A CE mark in the reply IP header describes
the opposite direction. Neither the per-copy histogram nor the combined
`ce_replies` count gives the forward fraction for a burst session.

`src/sender/ecn.rs::Ect1FeedbackSummary` records
[one outcome per sent probe](../measurements.md#ect1-feedback-per-probe).
`tests/sender_measurement_test.rs::classic_ecn_counts_signed_burst_marks_but_backs_off_once`
checks duplicate and distinct signed copies.
`src/sender/run/admission_tests.rs::ect1_feedback_requires_a_pending_probe_before_its_deadline`
checks the receive and expiry race. The [Linux rewrite test](../testing-netns.md#directional-ecn-rewrites)
compares the four EC2 outcomes with captures. These are cumulative
observations. They cannot reconstruct individual feedback windows,
prove support at a bottleneck or drive a scalable response on their own.

[RFC 9331 §4.3](https://www.rfc-editor.org/rfc/rfc9331.html#section-4.3)
also calls for Classic compatibility, loss response and detection of
problematic queues in uncontrolled environments. These checks and live
fallback remain open. The current ECT(1) sender retains per-reply AIMD.

### Offline L4S replay

Run `cargo test --locked --lib ecn::tests::replay` to reproduce the
[test-only model](../../src/sender/ecn/tests/replay.rs). It takes a fixed
trace of equal-size probes with one expected reply each. Proposed intervals
do not change the trace or the live sender.

The replay groups send times in half-open intervals of one reference RTT.
It closes each group after the end of the interval and the last first
reply or one-second deadline, whichever comes later. Groups retire in
send order even if replies reorder. Idle intervals have no effect.
Every probe must have confirmed local ECT(1) and a timely, usable EC2
of ECT(1) or CE. Only then is the marked fraction `M` defined.

The model applies the [RFC 8257 §3.3 estimator](https://www.rfc-editor.org/rfc/rfc8257.html#section-3.3)
to equal-size probes. Starting at one, `alpha` moves 1/16 of the way
toward `M` per complete group. A marked group divides the send interval
by `1 - alpha / 2` once. A clean group adds one probe per reference RTT
to the proposed rate, up to the initial rate. The interval cap is one
second. These are experimental pacing choices.

`cold_start_recovery_depends_on_rate` injects one mark in the first
group, followed by clean replies. At a 16 ms reference RTT, the time
from the first reduction to the original proposed rate was as follows.

| Initial probes per RTT | Initial interval | Clean groups to recover | Simulated time |
|---:|---:|---:|---:|
| 8 | 2 ms | 4 | 64 ms |
| 64 | 250 µs | 31 | 496 ms |

After 128 clean groups, a single mark took one clean group to recover
at both rates and at 16 ms and 64 ms RTT. Sustained marking reached
the cap. Startup therefore needs separate evaluation from steady state.

Loss, late replies, unavailable evidence, bleaching and changes to
ECT(0) all trigger replacement. Administrative replacement uses the
same transition. The model selects ECT(0) and hands the current gap
to the Classic controller for one capped doubling. Outstanding ECT(1)
groups cannot undo that decision. The replay does not test actual
socket remarking, shared-queue detection, variable sizes, reverse bursts
or fairness under competing traffic.

### Closed-loop simulation

The [closed-loop tests](../../src/sender/ecn/tests/replay/closed_loop.rs)
use the same observation windows and candidate controller. Each interval
now determines the next simulated send. Feedback arriving at a send
deadline applies first. Backoff can extend that deadline and recovery
can shorten subsequent gaps. Run the tests and print the measurements with

```sh
cargo test --locked --lib ecn::tests::replay::closed_loop -- --nocapture --test-threads=1
```

**Recovery after one mark.** With a fixed return delay, measure from the
first send after an extended gap to the first send after a gap back at
the initial interval. The warm run starts with 128 clean windows. Times
below are simulated milliseconds, rounded to two decimal places.

| RTT | Probes per RTT | Cold start | After warm-up |
|---:|---:|---:|---:|
| 16 ms | 8 | 66.75 | 18.06 |
| 16 ms | 64 | 496.13 | 16.26 |
| 64 ms | 8 | 267.01 | 72.26 |
| 64 ms | 64 | 1984.53 | 65.04 |

**Shared queue.** Two flows send equal-size probes into a FIFO serving
one packet per millisecond. Waiting at least 2 ms on entry causes a CE
mark. Queue wait adds to the reference RTT. The second flow starts half
an initial interval later. The test reverses start order and repeats
each case with two instances of the sender's Classic controller. It
counts departures in two consecutive five-second periods after a
five-second warm-up.

At half capacity each flow delivered 1,250 probes per period with no
marks. At twice capacity each flow initially requested 1,000 probes/s.
The table gives ranges across both start orders and both periods.

| RTT | Classic peer with Classic | Classic peer with candidate | Candidate |
|---:|---:|---:|---:|
| 16 ms | 1,686–1,690 | 25–34 | 4,883–4,922 |
| 64 ms | 1,722–1,764 | 2,632–2,643 | 666–732 |

At four times capacity, the first of two Classic flows delivered only
5–6 probes per period. In the mixed 16 ms case the Classic peer dropped
from 993 or 1,170 probes in the first period to 5 or 6 in the second.
The tests preserve these counterexamples so a change in behavior triggers
review. The candidate fails the coexistence check and remains offline.
These FIFO runs exclude drops, reverse congestion, TCP, dual queues and
hardware timing. Live fairness and stable long-run behavior remain open.

### Shared queue detection and fallback

The [detection tests](../../src/sender/ecn/tests/replay/closed_loop/detection.rs)
run with the same closed-loop command. They use a local heuristic for
the shared-queue problem described in [RFC 9331 §4.3.1](https://www.rfc-editor.org/rfc/rfc9331.html#section-4.3.1).
The detector sees only completed probe feedback. It has no access to the
simulated queue or the other sender's rate.

In each complete window the detector keeps the minimum RTT and the two
longest RTTs with forward CE. Both marked RTTs must be at least 4 ms
above that window's minimum. Two adjacent qualifying windows trigger
replacement. The threshold and confirmation period are experimental.
The model switches once to Classic ECT(0), discards outstanding ECT(1)
feedback and extends the pending send deadline if needed.

Both policies double the current interval up to the one-second cap.
The second also sets a minimum of one reference RTT for the first
Classic interval. Normal Classic feedback governs subsequent sends.
At twice capacity, ranges cover both start orders and both five-second
measurement periods. Time to first ECT(0) send is measured from the
start of the simulation.

| RTT | Transition | First ECT(0) send | Switching flow deliveries | Classic peer deliveries |
|---:|---|---:|---:|---:|
| 16 ms | Double | 76.3–76.8 ms | 4,018–4,541 | 94–199 |
| 16 ms | Double with RTT minimum | 88.3–88.8 ms | 198–199 | 4,016–4,048 |
| 64 ms | Double | 292.3–292.8 ms | 1,709–1,759 | 1,710–1,758 |
| 64 ms | Double with RTT minimum | 352.3–352.8 ms | 51–53 | 4,300–4,321 |

Neither policy consistently shared the queue. At four times capacity
the RTT minimum left the switching flow with only five departures per
period. At half capacity neither policy switched.

**Controls and limitations.** Unmarked jitter, an isolated delay spike
and a single step in propagation delay did not trigger the detector.
In a separate trace with forward CE, adding 5 ms to two return trips
per window triggered replacement despite zero forward queue delay.
The RTT observations cannot locate the delay. A lost probe triggered
the existing timeout fallback independently of the detector.

**Classic-only control.** With two Classic flows at four times capacity,
starting together or 1 ms apart produced delivery counts within one
packet of each other. At offsets of 125, 250 and 375 µs the first flow
reached the one-second cap. At 500 µs the second flow reached it. This
sensitivity to starting phase also occurred without scalable control.
All results are simulated. Live ECT(1) behavior remains unchanged.

### Classic recovery comparison

The [recovery tests](../../src/sender/ecn/tests/replay/closed_loop/recovery.rs)
use the same FIFO and measurement periods. Both Classic senders start
with the same reference RTT and offered rate. The second starts 0, 125,
250, 375, 500 or 1,000 µs later. Run the comparison with

```sh
cargo test --locked --lib ecn::tests::replay::closed_loop::recovery -- --nocapture --test-threads=1
```

The interval policy subtracts 1 ms on each admitted clean reply. The
experimental rate policy adds one probe per reference RTT. For a gap
`g` and reference RTT `R`, the next gap is `R / (R / g + 1)`, bounded by
the configured base interval. Both use the sender's Classic flight
rules, double the interval on admitted CE and cap it at one second.
A clean reply can reduce the next gap while a longer wait is already
scheduled. The simulator therefore tracks time at the cap from feedback
timestamps and splits it across measurement periods.

Each row covers six start offsets and two five-second periods with both
senders using the indicated policy. Delivery counts are FIFO departures.
Peak wait is the longest queue delay. Time at cap is the largest total
for one sender in a single period.
At half capacity both policies delivered 1,250 probes per sender per
period without marks.

| RTT | Load | Recovery | Per sender | Combined | Peak wait | Time at cap |
|---:|---:|---|---:|---:|---:|---:|
| 16 ms | 2× | Interval | 1,674–1,692 | 3,349–3,383 | 20 ms | 0 s |
| 16 ms | 2× | Rate | 1,869–1,879 | 3,739–3,757 | 6.30 ms | 0 s |
| 16 ms | 4× | Interval | 5–3,935 | 2,891–3,940 | 62.5 ms | 5 s |
| 16 ms | 4× | Rate | 1,869–1,878 | 3,738–3,756 | 6.39 ms | 0 s |
| 64 ms | 2× | Interval | 1,717–1,764 | 3,434–3,527 | 68 ms | 0 s |
| 64 ms | 2× | Rate | 1,424–2,140 | 3,287–3,564 | 5.74 ms | 0 s |
| 64 ms | 4× | Interval | 5–3,977 | 2,950–3,983 | 206.5 ms | 2.93 s |
| 64 ms | 4× | Rate | 1,528–1,989 | 3,257–3,594 | 5.73 ms | 0 s |

With two rate-based senders each delivered over a third of all departures
in every measured period. Peak waits fell, though combined delivery
sometimes fell too. At the one-second cap a single clean recovery step
leaves the interval policy waiting 999 ms between probes. The rate
policy recovers to about 15.75 ms at 16 ms RTT or 60.15 ms at 64 ms RTT.

**Mixed recovery.** At four times capacity the tests also pair one
sender of each kind in both start orders. At 16 ms RTT and a 250 µs
offset, starting the interval sender first left it with 5 departures
against 3,538 in the second period. Reversing the start order gave it
2,234 against 1,234. At 64 ms RTT the rate sender delivered only 81–140
probes per period across all offsets and orders. These results rule out
assuming that changing one peer fixes starvation. The rate policy stays
in the simulator.

### Reverse bursts and reordered replies

The [reverse burst tests](../../src/sender/ecn/tests/replay/closed_loop/reverse.rs)
extend the closed-loop simulation to multiple distinct copies per probe.
Run the tests and print the phase and first ECT(0) send time for each
false switch with

```sh
cargo test --locked --lib ecn::tests::replay::closed_loop::reverse -- --nocapture --test-threads=1
```

The ECT(1) candidate takes one forward EC2 outcome from the earliest
arriving copy. A later send window that finishes first waits for the
older window before either decision takes effect. Classic processes
copies in arrival order, breaking ties in transmission order. A CE mark
in either direction counts once per copy, including on a later copy.
Only the first arrival updates the RTT estimate and can earn recovery.

**False switches.** Each trial starts at 16 probes per reference RTT.
Three replies leave 1 ms apart. During the first two RTTs the simulator
applies forward CE in slots 0 and 1 without adding forward queue delay.
It adds return delay to replies for probes sent in four consecutive
slots, wrapping around the 16-slot period. The tests sweep all 16
starting positions. Each trial runs until the first Classic send or
eight RTTs. The table shows results with all three copies delayed.

| RTT | Extra return delay | Phases with a false switch | First ECT(0) send |
|---:|---:|---:|---:|
| 16 ms | 0 or 3 ms | 0 of 16 each | None |
| 16 ms | 4 ms | 3 of 16 | 50.86–52.96 ms |
| 16 ms | 8 ms | 3 of 16 | 50.86–56.96 ms |
| 64 ms | 0 or 3 ms | 0 of 16 each | None |
| 64 ms | 4 ms | 3 of 16 | 199.85–203.44 ms |
| 64 ms | 8 ms | 3 of 16 | 203.44–203.85 ms |

Only starting positions 0, 14 and 15 covered both marked slots.
Delaying just the first two copies caused no switches. The third copy
could overtake them and limit the extra delay to 2 ms. Adding reverse
CE to the selected bursts left switch times unchanged. With reverse CE
alone the candidate kept its initial rate in every trial.

These are deterministic counterexamples to locating a queue from RTT
and forward CE. The phase counts do not estimate a live false-positive
rate. The simulation assumes admitted copies, fixed spacing and no
loss in the burst sweep. Scalable pacing remains disabled.
