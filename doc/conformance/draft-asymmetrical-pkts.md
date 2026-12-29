# RFC 10052 conformance

RFC 10052 Type-12 requirements, implementation and tests.

Revision frozen: RFC 10052, September 2026.
Source: [RFC 10052](https://www.rfc-editor.org/rfc/rfc10052).

Summary: 47 clauses: 37 Compliant, 4 Partial, 0 Gap, 6 N-A, 0 Excluded.

## Scope

RFC 10052 was published from draft-ietf-ippm-asymmetrical-pkts-14. Its section
numbers and codepoints (Type 12, the C flag, the Address Group sub-TLVs) are the
same, so row IDs use those section numbers.

Type 12 is disabled on the reflector by default (`--reflected-control-max-count 0`).
Reply sizing depends on a known route MTU, which Linux, Windows and (for
native IPv6) macOS provide; see
[Reply size and route MTU](#reply-size-and-route-mtu). Burst timing is
best-effort; see [Burst timing](#burst-timing). The IPv6 Extension Header Control
sub-TLV (12) carried inside Type 12 is covered in the
[ext-hdr matrix](draft-stamp-ext-hdr.md).

The matrix leaves out keyword boilerplate, editorial and registry instructions,
and requirements on external IP/MPLS networks. The Clause column quotes the RFC,
trimmed with `...`.

## Clauses

| ID | Clause | Level | Role | Status | Evidence |
|---|---|---|---|---|---|
| asym-3-01 | "Length ... MUST NOT be smaller than 12 octets." | MUST NOT | Both | Compliant | `src/tlv/core.rs::REFLECTED_CONTROL_TLV_MIN_VALUE_SIZE` (12); `src/tlv/typed/reflected_control.rs` rejects shorter values and pads to 12. Tests: `test_reflected_control_wire_format_pads_to_min_12_bytes`, `test_reflected_control_invalid_length_rejected`, `a1_reflected_control_min_length_12_pre_14_rejected`. |
| asym-3-02 | "A Session-Sender MUST zero this flag [C] on transmission" | MUST | Sender | Compliant | `src/tlv/core.rs::TlvFlags::for_sender` leaves C clear, and `src/sender/packet.rs::build_reflected_control_tlv` never sets it. No sender code path sets C. Test: `tests/type12_policy_test.rs::sender_control_defaults_and_static_or_scaled_requests_clear_c` checks the sender in both families/authentication modes and static/AIMD-scaled Type 12 paths. |
| asym-3-03 | "the Session-Reflector MUST ignore its value on the receipt of a STAMP test packet" [C flag] | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` uses `src/tlv/list/processing.rs::get_reflected_control_request` and never reads the received C flag. Test: `tests/tlv_flag_semantics.rs::incoming_c_flag_on_request_is_ignored`. Wire test: `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` sends C in the request and checks independently determined output flags. |
| asym-3-04 | "A Session-Sender MAY include the Reflected Test Packet Control TLV in a STAMP test packet." | MAY | Sender | Compliant | `src/configuration.rs::Configuration::reflected_control_count`; `src/sender/packet.rs::build_reflected_control_tlv` adds the TLV for count 0, a maximum above 1 or `--reflected-control-no-ext-hdr`. Tests include `build_reflected_control_tlv_only_when_requested` and `tests/sender_measurement_test.rs::explicit_zero_count_never_requests_a_reply_or_records_loss`. |
| asym-3-05 | "the Session-Reflector MUST transmit a sequence of reflected test packets according to the following rules" | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` yields a `ReflectedControlBehavior`; both backends send it through `src/receiver/transmit/queue.rs::ReplyQueue`. Test: `tests/burst_transmission_test.rs`. See [decision order](#type-12-decision-order). |
| asym-3-06 | "The length of the reflected test packet MUST be the largest of" [base packet without Extra Padding, or the request aligned to four octets] | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` drops echoed Extra Padding, rounds the request up to a multiple of four with `src/sizing.rs::aligned_request` and pads if larger. Tests include `src/sizing.rs::alignment_and_padding_boundaries`, `reflected_control_strips_echoed_extra_padding`, `reflected_control_pads_to_four_octet_aligned_length`. |
| asym-3-07 | "the Session-Reflector MUST use the Extra Padding TLV ... to increase the length of the reflected test packet" | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` adds Extra Padding with `src/tlv/list/processing.rs::add_reply_padding`. Tests: `a1_reflected_control_length_padding_within_cap`, `tests/netns_conformance.rs::scenario_6_type12_multi_reply`. |
| asym-3-08 | "If the calculated length ... exceeds the MTU ..., the Session-Reflector MUST set the C flag ... and MUST transmit a single reflected packet of the length equal to MTU" | MUST | Reflector | Partial | `src/receiver/mtu.rs`, `src/receiver/transmit/shape.rs::fit_reply`; Linux, Windows and supported macOS IPv6 adapters; see [route MTU](#reply-size-and-route-mtu). Tests: `tests/netns_conformance.rs::scenario_6b_type12_limits`, `tests/route_mtu_test.rs`, `a1_reflected_control_length_request_exceeds_cap_sets_c_flag`, [namespace test](../testing-netns.md#reply-route-mtu-regression). |
| asym-3-09 | "Otherwise, the Session-Reflector MUST set the C flag to 0 in each reflected test packet" [MTU context] | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` sets C only on the non-conformant branch. Tests in `tests/tlv_flag_semantics.rs`: `a1_reflected_control_length_padding_within_cap`, `c_flag_clear_when_reflected_control_request_within_caps`. |
| asym-3-10 | "The number of reflected test packets in the sequence MUST equal the value of the Number of the Reflected Packets field." | MUST | Reflector | Compliant | `Transmission::send_next` (`src/receiver/transmit.rs`) and `ReplyQueue::schedule_next` (`src/receiver/transmit/queue.rs`) send the first reply plus the admitted copies. Test: `tests/burst_transmission_test.rs`. A send failure ends a burst early. |
| asym-3-11 | "the interval between the transmission of two consecutive reflected packets ... MUST be equal to the value in the Interval Between the Reflected Packets field" | MUST | Reflector | Partial | `src/receiver/transmit/queue.rs::next_deadline` advances absolute targets with a pacing floor and discards whole-slot backlog. `tests/netns_conformance.rs::scenario_6_type12_multi_reply` reports captured spacing errors. `tests/type12_policy_test.rs::concurrent_bursts_report_distinct_software_tx_timestamps` checks kernel timestamp correlation. See [Burst timing](#burst-timing). |
| asym-3-12 | "a Session-Reflector that supports the Reflected Test Control TLV MUST enforce limits on both the data rate (bytes per second) and the total data volume (bytes) of the STAMP payload it generates ..." | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing`; see [Type 12 limits](#type-12-limits). Test: `reflected_control_rate_and_volume_limits_set_c`. Exact-boundary tests: `tests/tlv_flag_semantics.rs::reflected_control_rate_boundary_does_not_round_down_excess_traffic`, `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` cover equality and fractional excess without truncation. |
| asym-3-13 | "If a test packet ... would generate traffic that exceeds either of these limits, the Session-Reflector MUST set the C flag to 1, and MUST transmit a single reflected packet" | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` sends one padded reply with C. Tests: `reflected_control_rate_and_volume_limits_set_c`, `reflected_control_count_above_cap_collapses_to_single_reply`, `reflected_control_interval_below_floor_collapses_to_single_reply`, `reflected_control_duration_limit_sets_c`. Wire test: `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` checks one 500-byte C reply for fractional rate excess and volume excess, including final signatures. |
| asym-3-14 | "Otherwise, the Session-Reflector MUST set the C flag to 0 in each reflected test packet." [rate/volume context] | MUST | Reflector | Compliant | Same branch as asym-3-09: one non-conformant flag covers the MTU and rate/volume triggers. Test: `tests/tlv_flag_semantics.rs::c_flag_clear_when_reflected_control_request_within_caps`. Wire test: `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` checks clear C at exact rate/volume equality in all six family/key profiles. |
| asym-3-15 | "If the Number of Reflected Packets field is set to zero, the Session-Reflector MUST NOT send any reflected packets." | MUST NOT | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` sends no reply to a new count-zero request. See [Type 12 decision order](#type-12-decision-order). Test: `reflected_control_count_zero_suppresses_reply`. Wire test: `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` verifies that a new enabled count-zero request emits no datagram. |
| asym-3-16 | "Furthermore, in this case, the Session-Reflector SHOULD discard the received STAMP test packet." | SHOULD | Reflector | Compliant | The enabled count-zero branch of `src/receiver/mod.rs::apply_semantic_tlv_processing` discards the request (see asym-3-15). |
| asym-3-17 | "a local policy MAY override this default behavior and specify an alternative handling" | MAY | Reflector | Compliant | With `--reflected-control-max-count 0` the reflector treats Type 12 as unsupported and replies once with U. Non-new requests get the single U-flagged reply of asym-5-08. |
| asym-3.1-01 | "A multicast network that uses an active performance measurement method for In-Service rate estimation MUST include a rate control mechanism that bounds and regulates the generation of measurement packets." | MUST | N-A | N-A | Requirement on the multicast network design, not on a STAMP endpoint. |
| asym-3.1-02 | "The rate control mechanism MUST ensure that probe traffic remains non-intrusive, predictable, and consistent with the operational characteristics of the multicast topology." | MUST | N-A | N-A | Network design requirement, as asym-3.1-01. |
| asym-3.1-03 | "implementations SHOULD provide operators with the ability to configure rate limits and pacing parameters ..." | SHOULD | Reflector | Compliant | `src/configuration.rs::Configuration::reflected_control_max_size` and the other [Type 12 limits](#type-12-limits); `RuntimeCaps` (`src/receiver/limits.rs`) lets the control API change them at run time. |
| asym-3.1.1-01 | "lengths of MAC Address Group Mask and MAC Address Group fields MUST be equal, valid values for the Sub-TLV Length are 4, 12, and 16" | MUST | Both | Compliant | `src/receiver/reflected_control.rs::parse_reflected_control_sub_tlvs` accepts 4, 12 and 16 and splits the value in halves. The sender does not originate this sub-TLV. Test: `l2_group_matches_any_local_length_mismatch_never_matches`. |
| asym-3.1.1-02 | "Any other value MUST be considered by the Session-Reflector as a malformed sub-TLV." | MUST | Reflector | Compliant | `src/receiver/reflected_control.rs::parse_reflected_control_sub_tlvs` skips other lengths, so they take no part in matching. The RFC prescribes no specific response. Test: `tests/tlv_flag_semantics.rs::a1_reflected_control_l2_malformed_length_does_not_drop`. |
| asym-3.1.1-03 | "If the Session-Reflector applies the ... Mask ... and the result is equal to ... the Layer 2 Address Group field, then the Session-Reflector MUST stop processing the ... sub-TLV" | MUST | Reflector | Compliant | `src/receiver/reflected_control.rs::l2_group_matches_any_local` masks each local MAC. Tests: `l2_group_matches_any_local_masked_match`, `a1_reflected_control_l2_match_replies_normally`, netns `scenario_5_address_group_filters`. |
| asym-3.1.1-04 | "If no matches are found, the Session-Reflector MUST stop processing the received packet." [L2] | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` drops the packet without a reply. Tests: `a1_reflected_control_l2_mismatch_suppresses_reply`, `tests/netns_conformance.rs::scenario_5_address_group_filters`. Repeated groups: `tests/tlv_flag_semantics.rs::repeated_address_groups_cannot_overwrite_an_earlier_mismatch` verifies that either order of a match/mismatch still suppresses the reply. |
| asym-3.1.2-01 | "Sub-TLV Length ... equals either 8 ... or 20 ... Any other value MUST be considered by the Session-Reflector as a malformed sub-TLV." | MUST | Reflector | Compliant | `src/receiver/reflected_control.rs::parse_reflected_control_sub_tlvs` accepts 8 and 20 and skips other lengths. Test: `tests/tlv_flag_semantics.rs::reflected_control_malformed_l3_lengths_do_not_filter_or_hide_later_groups` exercises malformed entries through packet processing, then a later valid matching or nonmatching group. This establishes the parser/decision path; it is not a malformed-L3 packet capture. |
| asym-3.1.2-02 | "Reserved: A three-octet field. The field MUST be set to zeros on transmission" | MUST | Sender | N-A | The sender does not originate the L3 Address Group sub-TLV. The reflector ignores the reserved octets (`src/receiver/reflected_control.rs::parse_reflected_control_sub_tlvs`). |
| asym-3.1.2-03 | "if the Session-Reflector applies it ... and the result is equal to the value in the IP Prefix field, then the Session-Reflector MUST stop processing the ... sub-TLV" | MUST | Reflector | Compliant | `src/receiver/reflected_control.rs::l3_group_matches_any_local` masks each local address of the same family. Tests: `a1_reflected_control_l2_and_l3_both_match_replies_normally`, netns `scenario_5_address_group_filters`. |
| asym-3.1.2-04 | "If no matches are found, the Session-Reflector MUST stop processing the received packet." [L3] | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` drops the packet without a reply. Tests: `a1_reflected_control_l3_mismatch_suppresses_reply`, `tests/netns_conformance.rs::scenario_5_address_group_filters`. Repeated-group tests: `tests/tlv_flag_semantics.rs::repeated_address_groups_cannot_overwrite_an_earlier_mismatch`, `tests/type12_policy_test.rs::every_l3_group_must_match_before_wire_reflection` verify that every valid group must match, regardless of order. |
| asym-4.1.1-01 | "A service subscriber performing extensive rate measurements on the operational network, SHOULD consider the Consideration 6 ... and be mindful of limits placed on their service by the Service Provider." | SHOULD | N-A | N-A | Guidance for the operator's judgment, with no protocol action to implement. |
| asym-4.2-01 | "The Session-Reflector MUST use the source IP address of the received STAMP test packet as the destination IP address of the reflected test packet" | MUST | Reflector | Compliant | `Transmission::send_next` (`src/receiver/transmit.rs`) sends to the request source unless an authorized Return Path alternate applies. Tests: `tests/burst_transmission_test.rs`, loopback round trips. |
| asym-4.2-02 | "and MUST use one of the IP addresses associated with the node as the source IP address for that packet" | MUST | Reflector | Compliant | Both backends reply from UDP sockets bound to a local or wildcard address (`src/receiver/nix.rs`, `src/receiver/pnet.rs`), so the OS chooses a local source. Linux source pinning uses only a matched local Destination Node Address. Test: `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` checks the source address against the bound Linux node endpoint over IPv4/IPv6 in open, keyed-open and authenticated modes. This is UDP unicast evidence, not a multicast topology or pnet-capture certification. |
| asym-4.3-01 | "a Session-Sender MUST NOT include a Return Path Control Code Sub-TLV with the Control Code flag set to No Reply Requested in the same test packet as the Reflected Test Packet Control TLV ..." | MUST NOT | Sender | Compliant | `src/configuration.rs::Configuration::validate` rejects the combination. Test: `test_return_path_no_reply_conflicts_with_reflected_control`. |
| asym-4.3-02 | "A Session-Reflector that supports both TLVs MUST set the U flag to 1 in Return Path and Reflected Test Packet Control TLVs in the reflected STAMP packet." | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` sets U on both TLVs and sends one normal reply. Test: `tests/tlv_flag_semantics.rs::return_path_no_reply_conflict_sets_u_on_both_tlvs`. |
| asym-4.3-03 | "the Session-Reflector SHOULD log a notification to inform an operator about the misconstructed STAMP packet." | SHOULD | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` logs a rate-limited warning (`warn_throttled!`) on the asym-4.3-02 path. |
| asym-5-01 | "spoofed STAMP test packets with the Reflected Test Packet Control TLV can be exploited to conduct a Denial-of-Service (DoS) attack. Hence, implementations MUST use an identity protection mechanism." | MUST | Both | Compliant (authenticated protected profile) | The scored profile uses `--auth-mode A`, a key source and `--verify-tlv-hmac`, with Type 12 explicitly enabled. Tests: `tests/type12_policy_test.rs::protected_type12_profile_rejects_unverified_amplification`, `tests/type12_policy_test.rs::sender_control_defaults_and_static_or_scaled_requests_clear_c`. These check both application roles and signatures. An enabled permissive open reflector is outside this claim; an optional HMAC that may be absent does not enforce the protected profile. See [Identity protection](#identity-protection). |
| asym-5-02 | "an implementation ... MUST provide administrative control of support of the Reflected Test Packet Control TLV ... with it being disabled by default." | MUST | Reflector | Compliant | `src/configuration.rs::Configuration::reflected_control_max_count` defaults to 0 (disabled, U reply); the control API can change it. Tests: `test_reflected_control_max_count_defaults_to_zero`, `reflected_control_disabled_by_default_emits_no_extra_copies`. |
| asym-5-03 | "either STAMP authentication mode [RFC8762] or HMAC TLV [RFC8972] SHOULD be used for a STAMP test session containing the Reflected Test Packet Control TLV." | SHOULD | Both | Compliant | Type 12 processing and HMAC signing share one path in `src/receiver/assemble.rs::assemble_unauth_answer_with_tlvs` and `assemble_auth_answer_with_tlvs`. Any combination is allowed. |
| asym-5-04 | "a Session-Reflector implementation that supports the new TLV MUST provide a mechanism to limit the reflection rate and volume of STAMP test packets" | MUST | Reflector | Compliant | Same mechanisms as asym-3-12, plus a burst-duration limit that bounds how long one request holds a reply-queue slot; see [Type 12 limits](#type-12-limits). Tests: `tests/tlv_flag_semantics.rs::reflected_control_rate_boundary_does_not_round_down_excess_traffic`, `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire` exercise both configured mechanisms through packet processing and dispatch. Duration: `tests/tlv_flag_semantics.rs::reflected_control_duration_limit_sets_c`, `tests/type12_policy_test.rs::long_burst_gets_one_c_reply_and_does_not_hold_the_reply_queue`. |
| asym-5-05 | "parameters in the first STAMP test packet with the Reflected Test Packet Control TLV MUST be selected conservatively." | MUST | Sender | Compliant | `src/sender/burst.rs::Burst` starts each configured burst session with count 1, zero length and zero interval. The default omits Type 12 and explicit zero stays zero. `tests/type12_policy_test.rs::sender_control_defaults_and_static_or_scaled_requests_clear_c` captures the initial requests. `tests/netns_conformance.rs::scenario_6_type12_multi_reply` checks the progression from one to four copies. `src/sender/run/admission_tests.rs::type12_growth_requires_distinct_signed_copies_and_restarts_after_c_or_ce` and `src/sender/burst.rs::partial_burst_timeout_resets_and_late_copies_cannot_restore_it` check backoff and recovery. |
| asym-5-06 | "a Session-Sender SHOULD sign packets using the HMAC TLV when sending such messages in unauthenticated mode [RFC8762]." | SHOULD | Sender | Compliant | `src/configuration.rs::Configuration::hmac_key` and `--hmac-key-file` work in unauthenticated mode together with `--reflected-control-*`; `src/configuration.rs::Configuration::validate` places no restriction on the combination. |
| asym-5-07 | "a STAMP Session-Reflector SHOULD use the value of the Sequence Number field [RFC8762] of the received STAMP test packet" [to detect replays] | SHOULD | Reflector | Compliant | `src/receiver/replay.rs::evaluate_replay`, `Session::classify_replay` and `Session::commit_replay` (`src/session.rs`); see [Replay handling](#replay-handling). Tests: `non_monotonic_control_gets_one_u_flagged_reply`, `tests/replay_control_test.rs`. |
| asym-5-08 | "If that value ... is not monotonically increasing, then the Session-Reflector MUST respond with a single reflected packet, setting the U flag to 1" | MUST | Reflector | Compliant | `src/receiver/mod.rs::apply_semantic_tlv_processing` sets U and ignores count, padding and interval. Tests: `non_monotonic_control_preserves_tlv_validation_and_group_filters`, `non_monotonic_control_does_not_execute_zero_count_or_disabled_requests`, `tests/replay_control_test.rs`. |
| asym-5-09 | "A Session-Sender SHOULD NOT send the next STAMP test packet with the Reflected Test Packet Control TLV before the Session-Reflector is expected to complete transmitting all reflected packets ..." | SHOULD NOT | Sender | Compliant | `src/sender/run.rs::SingleReplyWait` waits for one admitted reply or its deadline. `src/sender/burst.rs::Pacing` estimates multi-copy completion from first-reply RTT and requested spacing. The group shares these waits for probes and retries to the same IP. Tests: `tests/sender_measurement_test.rs::type12_single_copy_waits_for_the_matching_reply_before_sending_again`, `tests/sender_measurement_test.rs::type12_single_copy_releases_an_overdue_retry_after_the_probe_loop`, `tests/sender_measurement_test.rs::type12_span_holds_scheduled_probes_and_access_report_retries`, `src/sender/schedule/timeline_tests.rs::burst_floor_preserves_the_draw_and_rebases_the_following_gap`. See [burst timing](#burst-timing). |
| asym-5-10 | "When planning In-Service capacity measurement operators SHOULD follow recommendations formulated in Sections 3 and 7 of [RFC7497]." | SHOULD | N-A | N-A | Operator planning guidance that refers to another document. |
| asym-5-11 | "Implementations and operational procedures SHOULD ensure that the use of STAMP for In-Service measurement does not unintentionally degrade data traffic or lead to misinterpretation of ECN-related congestion signals." | SHOULD | Both | Partial | The sender starts conservatively, the reflector enforces [Type 12 limits](#type-12-limits), and [ECN diagnostics](../measurements.md#directional-ecn-diagnostics) distinguish unknown feedback from observed changes. [Bottleneck measurements](../testing-netns.md#classic-ecn-bottleneck) cover one competing TCP flow on a Linux virtual link. Tests: `tests/netns/congestion.rs::scenario_14_classic_ecn_bottleneck`, `tests/type12_policy_test.rs::exact_rate_volume_and_zero_count_decisions_reach_the_wire`, `src/sender/ecn/tests.rs::ecn_unknown_reasons_are_exclusive_and_do_not_fabricate_transitions`. |
| asym-5-12 | "Appropriate thresholds and mitigation actions remain deployment-specific and SHOULD be guided by operator policy and network performance objectives." | SHOULD | N-A | N-A | Operator policy guidance with no protocol action. |
| asym-5-13 | "Section 3.1.5 of [RFC8085] determines that a UDP congestion control SHOULD respond quickly to experienced congestion and account for loss rate and response time when choosing a new rate." | SHOULD | Both | Partial | `src/sender/congestion.rs::PathEstimate` uses smoothed RTT and the recent first-reply timeout fraction for ECT(0) backoff. The detection timeout and reflector caps remain fixed by policy. ECT(1) lacks this response. Tests include `tests/sender_measurement_test.rs::classic_backoff_uses_first_reply_rtt_and_expired_probe_fraction` and `src/sender/run/admission_tests.rs::classic_type12_distinguishes_missing_copies_from_an_unanswered_probe`. See [UDP congestion control](#udp-congestion-control). |

## Notes

### Type 12 decision order

`src/receiver/mod.rs::apply_semantic_tlv_processing` handles a Type 12 request
in this order, after identity, TLV integrity and Address Group checks:

1. Return Path "no reply requested" with a nonzero Type 12 request: U on both
   TLVs, one normal reply, and a warning in the log (asym-4.3-02, asym-4.3-03).
2. Replayed, reordered or out-of-window sequence number: U on Type 12, one
   reply, request fields ignored (asym-5-08).
3. Type 12 disabled (`--reflected-control-max-count 0`): U on Type 12, one
   normal reply, as a reflector without Type 12 support (RFC 8972 §4). A
   group mismatch has already dropped the packet, so it gets no U reply.
4. Count zero: no reply; the request is discarded (asym-3-15, asym-3-16).
5. A count, interval, size, rate, volume or duration limit exceeded, or
   padding that cannot be encoded: one padded reply with C set (asym-3-13).
   Every limit is checked, and each one exceeded is counted.
6. Otherwise: the first reply plus the requested copies, with C clear.

### Type 12 limits

Each request is checked against these limits:

| Option | Default | Checks |
|---|---|---|
| `--reflected-control-max-count` | 0 (Type 12 disabled) | requested count |
| `--reflected-control-min-interval-ns` | 1000 ns | interval, when count > 1 |
| `--reflected-control-max-size` | 1500 bytes | requested length, rounded up to four octets |
| `--reflected-control-max-rate` | 12,500,000 B/s | reply size x 10^9 / interval, in bytes per second |
| `--reflected-control-max-volume` | 1,500,000 bytes | reply size x count, in bytes |
| `--reflected-control-max-duration-ms` | 1000 ms | (count - 1) x interval |

A burst holds one `--reflector-queue-capacity` slot until its last copy is
sent, so the duration limit bounds how long one request keeps that slot
(RFC 10052 §5). Without it, 1024 requests for 16 copies 4.29 s apart would
fill the default queue for about 64 s. A duration exactly at the limit is
admitted (`src/receiver/mod.rs::burst_exceeds_duration`).

`src/receiver/reflected_control.rs::burst_limits` evaluates all ceilings
against the calculated size before administrative or route limits. A
multi-copy request with zero spacing exceeds every configured byte rate.
`tests/netns_conformance.rs::scenario_6b_type12_limits` captures the count,
rate, volume and zero-reply cases separately over IPv4 and IPv6.

The rate check compares wide integer products instead of a rounded
bytes-per-second quotient, so fractional excess is rejected: 500 bytes every
99,999,999 ns exceeds 5,000 B/s. The control API (`PATCH /v1/caps`) and the
TOML file can set every limit; `RuntimeCaps` (`src/receiver/limits.rs`) holds
the live values. `--max-pps` limits replies per source address and counts
every copy.

### UDP congestion control

[RFC 10052 §5](https://www.rfc-editor.org/info/rfc10052/#section-5)
explicitly discusses the rate response of a UDP controller during
in-service tests. Section 7.2 lists RFC 8085 as informative. We assess
the recommendation repeated in §5 under asym-5-13 and use the surrounding
UDP guidance to explain its limits. This review covers unicast STAMP.
Multicast network controls remain separate under asym-3.1-01 and -02.

**What changes after a loss.** With `--cos --ecn 2`, a nonzero reply
timeout and an active two-copy request, the following outcomes apply
to otherwise clean, matching feedback. The configured ceiling is three.

| Distinct replies before the deadline | Next requested count | Effect of expiry on probe pacing |
|---|---:|---|
| Zero | 1 | One Classic ECN backoff if the flight is still eligible |
| One | 1 | None. The first reply already answered the probe. |
| Two | 3 | None. The complete burst earns growth. |

`src/sender/run/admission_tests.rs::classic_type12_distinguishes_missing_copies_from_an_unanswered_probe`
checks signed replies and the request count immediately before and at
expiry. The [Classic controller](draft-stamp-cos-ecn.md#sender-rate-response)
groups timeouts and CE from the same flight. ECT(1) backs off per marked
reply. Without CoS and an ECT codepoint, Type 12 can still reduce the
requested count, but there is no adaptive probe interval.

**Which UDP guidance applies.** The following limits matter when deciding
whether a measurement is suitable for a shared path.

| RFC 8085 guidance | Application to stamp-suite |
|---|---|
| [§3.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1) and [§3.1.4](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.4) on aggregate and bidirectional traffic | Include every session to the same host, retries and all reflected copies. `src/sender/run/destination.rs::Destination` shares Type 12 completion times within one group per destination IP. The optional [destination budget](../usage.md#destination-packet-budget) includes probes, retries and requested copies. Congestion feedback remains per session. Separate calls and processes have no shared budget. The reflector limits individual requests and can limit each source. It has no feedback loop for congestion on its own outgoing path. |
| [§§3.1.2–3.1.3](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.2) on traffic volume | Assess datagrams per RTT in each direction. One sparse request can generate a bulk reply stream. For sparse exchanges the guidance favors at most one datagram per RTT on average per destination. With no return traffic and no RTT estimate, the recommendation is at most one every three seconds. The CLI does not enforce these bounds. Sustained bulk traffic needs evidence of TCP-compatible sharing. |
| [§3.1.1](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.1) and [§3.1.5](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.5) on latency, loss and reaction time | A loss timer based on estimated latency must trigger conservative pacing on expiry. Here the timeout is operator-set. Classic ECN can extend the pending send gap on a mark or expiry. `src/rate_control.rs::AimdController` combines configured backoff with a [measured interval](draft-stamp-cos-ecn.md#sender-rate-response) for ECT(0). A fixed timeout can span many RTTs. |
| [§3.1.6](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.6) on pacing | The reflector [paces copies](#burst-timing) and [limits each request](#type-12-limits). Grouped sessions delay probes and retries until estimated burst completion for the destination IP. Separate groups can overlap. |
| [§3.1.7](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.7) on ECN | ECN use requires compatible feedback, per-datagram observation, CE reporting and a congestion response. The [CoS profile](draft-stamp-cos-ecn.md#response-limits) depends on peer support and OS metadata. Diagnostics can flag bleaching or missing feedback. There is no automatic negotiation or fallback based on those observations. |
| [§§3.1.9–3.1.10](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.9) and [§3.6](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.6) on restricted deployments | Relying on reserved capacity requires explicit provisioning and containment. A run limit ends a test at a preset point. It cannot detect sustained congestion and stop a test in response. See [operator precautions](../usage.md#planning-type-12-traffic). |

`src/sender/run/destination.rs::packet_gap` computes an operator-set
minimum wait per exchange. It budgets requested packets, so it cannot
bound byte rates or unexpected fallback replies.
`tests/micro_session_sender_test.rs::destination_budget_spans_members_even_without_type12_replies`
checks shared pacing for ordinary and zero-copy probes.
`src/sender/run/admission_tests.rs::destination_budget_tracks_the_signed_request_through_growth_and_reset`
and `src/sender/run/access_report_tests.rs::destination_budget_delays_retry_but_never_retry_exhaustion`
check changing counts and retransmissions.

The [controlled bottleneck test](../testing-netns.md#classic-ecn-bottleneck)
compares TCP alone and with two concurrent STAMP sessions requesting
Type 12 bursts. It records payload sizes, CE, queue drops and throughput
for each direction. A separate outage tests repeated loss. Compare the
decision delays in RTTs and aggregate STAMP/TCP throughput ratio with
[§3.1.5](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.5),
which gives a response within the next RTT as an example and recommends
bandwidth use within an order of magnitude of TCP. The delay starts at
feedback receipt or timeout expiry, so a long configured timeout can hide
many RTTs of loss. These short samples cannot establish sustained fairness
or bound the impact on other traffic.

### Reply size and route MTU

On Linux the reflector looks up the route MTU for the reply destination before
each copy (`src/receiver/mtu.rs`), through the `--interface` device or VRF when
one is bound. It subtracts IP, UDP and SRH overhead and trims padding in
`fit_reply` (`src/receiver/transmit/shape.rs`) without cutting mandatory
fields. Route and link notifications and a 250 ms cache expiry track changes;
Don't Fragment prevents fragmentation if the route changes between lookup and
send. A trimmed reply is sent once with C set.

Windows queries the path or interface estimate on each attempt. macOS queries
native unicast IPv6 destinations through a temporary connected socket, without
sending UDP probes or touching the reflector's own socket. Neither caches the
result. macOS does not cover IPv4, mapped peers, interface pinning (including
`--interface`) or SRv6, and its temporary local port does not reproduce
port-specific routing policy. See
[reply route MTU](../usage.md#reply-size-and-route-mtu) for platform limits.

The reflector removes incoming padding before checking whether the optional
headers fit. The signed test `type12_replaces_request_padding_before_trimming_headers`
covers retention and removal. [Status counters](../control-plane.md#status)
report the total reduction and the shortfall below the route target separately.
`type12_route_remainders_preserve_hmac_and_count_exact_missing_bytes` checks
the exact difference and the final signatures.

Limits behind the Partial score of asym-3-08:

- A lower administrative payload cap takes precedence over filling the route
  MTU. If mandatory fields exceed either budget, the reflector drops the
  reply. The capture test `scenario_6b_type12_limits` checks both the full
  1500-byte IP packet and a 1399-byte payload cap.

- When the budget leaves a remainder of 1 to 3 bytes, no TLV header fits, so the
  reply stays slightly short of the MTU.
- With BER, any non-empty padding must contain whole pattern repetitions.
  When the requested length or MTU would split one, the reflector rounds
  down and sends one reply with C on both TLVs. Test
  `src/receiver/transmit/type12_diagnostics_tests.rs::type12_ber_mirrors_limits_and_never_sends_partial_patterns`
  covers this case and a count limit with unchanged padding.
- If the route MTU cannot be determined, the reply is dropped. On unsupported
  platforms and address profiles, every reply to an admitted Type 12 request
  is dropped.
- This is route MTU lookup, not active path MTU probing.

### Burst timing

For a single copy, the sender waits for an admitted reply to that probe.
This covers warm-up, recovery and IPv6 extension-header control. The wait
ends at the reply timeout or, if earlier, the report deadline armed by the
same packet. With timed expiry disabled, the sender uses a three-second
pacing limit based on [RFC 8085 §3.1.3](https://www.rfc-editor.org/rfc/rfc8085.html#section-3.1.3).
That limit never marks a probe lost. Tests
`src/sender/run/pending_tests.rs::type12_single_copy_timeout_bounds_pacing_without_changing_loss_policy`
and `src/sender/run/pending_tests.rs::type12_single_copy_rejects_an_older_answer_and_shutdown_interrupts_the_wait`
cover silent peers, delayed replies and cancellation.
A zero-copy request expects no transmission and needs no wait.

`src/sender/burst.rs::Flight::span` computes `(count - 1) × interval`
from the transmitted request, including ECN scaling. For multiple copies,
the sender adds the latest validated first-reply RTT to that span at
socket acceptance. The RTT includes forward transit, reflector processing
and reverse transit. If the first valid copy arrives later than predicted,
the sender waits the full span from that arrival. Later copies do not
update the estimate. A periodic or Poisson probe uses
the later of that deadline and its congestion-adjusted schedule.
`src/sender/access_report.rs::AccessReportRetransmitState::paced_deadline`
applies the same minimum to pending retransmissions through the final
reply wait. The startup warning uses the configured maximum count.

The score covers expected completion. A sender group queues Type 12
requests to the same IP across members, including retries. Unexpected
delays or separate groups can still cause transmissions to overlap.
`tests/micro_session_sender_test.rs::type12_members_share_warmup_and_final_burst_deadlines`
checks stale replies, late first copies and a final burst that outlives
its sender. `src/sender/burst.rs::first_copy_turnaround_extends_only_the_current_burst`
and `src/sender/burst.rs::old_or_invalid_echo_cannot_retime_a_newer_burst`
check timing updates, ordering and integrity failure.

Both backends use [absolute deadlines](../architecture.md) from the first
successful dispatch. A late copy can shorten the next gap, subject to the
administrative pacing limits. A full interval of lateness resets the
schedule. The queue retains its reservation through the last copy.
`tests/reply_queue_test.rs` covers saturation, recovery and shutdown.
`burst_deadlines_preserve_phase_respect_limits_and_discard_backlog` checks
late decisions against synthetic times.

Scheduling, finalization and egress queues can change the measured spacing.
The [TX measurement procedure](../testing-hardware-timestamps.md#measuring-type-12-pacing)
reports hardware and software observations separately. A scheduling
tolerance, a virtual-link capture or a software timestamp cannot establish
nanosecond equality at a physical interface. Asym-3-11 remains Partial.

### Replay handling

Replay state is kept per session, keyed by both UDP endpoints, the SSID and
the optional sender Micro-session ID. `ProcessingContext::replay_verdict`
carries the verdict into Type 12 processing. Both backends send the single
U-flagged reply through the normal finalization and signing path.
Both `--drop-replayed` and `--strict-replay-admission` preserve these
Type 12 replies. The shared processor test
`src/receiver/tests.rs::non_monotonic_control_gets_one_u_flagged_reply`
covers both policies and the default.
`tests/replay_control_test.rs` checks reply count, size and U flag, both HMACs,
stateless and stateful sequences, wraparound and SSID isolation with
`--drop-replayed` on and off over IPv4 and IPv6.

### Identity protection

The protected profile scored in asym-5-01 combines authenticated base packets
with `--verify-tlv-hmac` and a configured key source. A request that fails base
integrity gets no reply. A missing or failed extension HMAC stops Type 12
processing; the request gets one I-flagged echo. A valid request gets its
admitted burst. In open mode, a keyed reflector that verifies optional HMACs
still accepts a request with no HMAC TLV, so that configuration is outside
this claim.

The wire tests run on Linux with the nix backend over software loopback. They
verify the final base and TLV signatures and show that a clear C means the
request was admitted. They do not establish exact timing, a multicast tree,
native platforms or pnet capture. Every well-formed Address Group filter must
match a local address, and a later match cannot override an earlier mismatch.
Malformed L3 filters are skipped without hiding valid later ones.
