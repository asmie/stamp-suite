# BER migration

Both endpoints now use the temporary IANA assignments from
[draft-ietf-bpm-stamp-ber-02 §4](https://www.ietf.org/archive/id/draft-ietf-bpm-stamp-ber-02.txt#section-4).
The wire numbers changed even though the count, burst and pattern fields have
the same layout as in 1.1.x. Upgrade both endpoints to keep measuring BER.

## Upgrading

1. Upgrade the sender and the reflector together. Delay and loss keep working
   with a mixed pair; only BER stops (see [Old peers](#old-peers)).
2. Make explicit patterns at least four bytes long by repeating them:
   `--ber-pattern aa55` becomes `--ber-pattern aa55aa55`. The old default,
   `ff00`, is rejected too. Without `--ber-pattern` the sender omits sub-TLV 13.
   Configure [the same provisioned pattern](usage.md#residual-bit-error-rate)
   on both endpoints or leave both at the default `FF00FF00`.
3. Choose a padding size that holds whole repetitions of the pattern: a
   multiple of four for four-byte patterns, of five for five-byte patterns.
4. Remove `--ber-omit-burst` and `ber_omit_burst`. The new format always
   carries the burst field. Setting either one stops startup with an error,
   even when BER is disabled.

## Wire format

| Revision | BER fields and pattern |
|---|---|
| gandhi -07 and ippm -00 | Separate top-level pattern, count and optional maximum-burst TLVs; two-byte default pattern. |
| ippm -01 | One TLV with a four-byte count; optional pattern and maximum-burst sub-TLVs. Explicit patterns have a length divisible by four. |
| bpm -01 (1.1.x) | One TLV with two fixed four-byte fields: count, then maximum burst. Optional pattern sub-TLV; its value needs at least four bytes. Default pattern is `FF00FF00`. |
| bpm -02 wire numbers | Same fields as bpm -01. Type 15 replaces Type 243 and nested Type 13 replaces Type 241. |

The [IANA STAMP registries](https://www.iana.org/assignments/stamp-tlv-types)
list both temporary allocations through 7 December 2027. Type 13 here
belongs to the sub-TLV registry. The endpoint constants are in `src/tlv/core.rs`.

The value is at least eight bytes and may contain any number of sub-TLVs, with
at most one known pattern sub-TLV. A burst of zero with a nonzero count means
the reflector could not calculate the burst. The sender then keeps the count
sample but records no burst sample; JSON and CSV show a null burst and a zero
burst sample count.

## Old peers

Nothing guesses the format from a TLV's length. The reflector answers
retired outer Types 240–243 with U. A peer that does not support Type 15 should
answer with U too, and the sender then disables BER while delay and loss
measurements continue. A reflector without TLV support, such as
`--tlv-mode ignore`, returns the request's U flags unchanged and has the same
effect. `tests/ber_measurement_test.rs` covers both cases
(`unsupported_peer_disables_ber_only`,
`tlv_unaware_reflector_disables_ber_with_one_warning`).

## Reflector behavior

The reflector checks BER before the other TLV updates, after base and TLV
HMAC verification and session admission:

- A BER value shorter than eight bytes gets M and C.
- A pattern shorter than four bytes gets M on the sub-TLV and C on the
  BER TLV. Later child bytes stay opaque. Later extension TLVs get U and
  retain their values. The reflector still signs the reply when required.
- Unknown sub-TLVs get U and keep their values.
- Missing, empty, duplicate or misaligned request padding gets C on the BER
  TLV. Duplicate BER TLVs and duplicate pattern sub-TLVs also trigger C.
- Values that failed HMAC verification, and their padding, are echoed
  unchanged.

The reflector skips measurement and padding repair for invalid BER requests.
Valid requests receive repaired padding. Signing follows all reply changes.

Type 12 can change the size of the reflected padding without invalidating
the forward count. The reflector repeats the full pattern to fill the
requested value, uses an empty Extra Padding TLV when only its header fits,
or omits it when the base and other TLVs already meet the requested length.
Every copy carries the same forward result.

When the requested length would split a pattern or leave less than four
bytes for a padding header, the reflector sends the largest shorter reply
it can encode. It sets C on Type 12 and BER and sends just one copy. The
same flags apply to other Type 12 limits, even if the padding size stays
unchanged. For route MTU fitting, optional reflected-header TLVs are
removed first. A standalone BER reply must retain at least one whole
pattern. A reply is dropped if mandatory fields cannot fit. Route-MTU
sizing works on Linux, on Windows, and on macOS for native unicast IPv6; see
[Reply size and route MTU](usage.md#reply-size-and-route-mtu). There is no
end-to-end path-MTU probing.

## Sender behavior

After integrity and session checks, U on Extra Padding, the BER TLV or a
BER sub-TLV disables BER for the rest of the run (§5.1). The sender logs
one warning, reports `disabled_by_peer` and continues measuring delay and
loss. It ignores U after a malformed TLV or BER sub-TLV because the peer
can echo the original flags on unprocessed extensions.

C alone or duplicate patterns drop that reply's BER sample. A change
in padding size also drops the sample for symmetric probes. When you set
`--ber-pattern`, the peer must return the same pattern sub-TLV, even for
`ff00ff00`. A missing or changed pattern makes
both directions unavailable for that reply. An impossible forward count
or burst alone leaves usable reverse padding eligible for measurement.
The sender fits whole pattern repetitions to the route MTU after
accounting for the BER TLV itself. Fixed padding still defaults to 64 bytes.
Use [automatic padding](usage.md#automatic-ber-padding) to let the sender
grow the padding to the available route budget. This requires a kernel
MTU estimate even when no reflected headers are requested.

With Type 12, the sender accepts a reply with resized, empty or omitted
padding if the reflector acknowledges the control and reports no conformance
error. It counts the first valid forward result once per probe and each
valid reverse result once per reflector sequence number. Empty or omitted
padding yields no reverse sample. C on either Type 12 or BER excludes both
directions.

For sender dashboards, use `ber.replies_received` for admitted replies
and each direction's `valid_samples` and `excluded_samples` for BER.
Directional `packets_received` remains an alias for `valid_samples`.
Intervals with only exclusions now appear in the report. Treat missing
ratios as unavailable and keep them out of averages.
See [sender BER counters](measurements.md#reading-sender-ber-counters).

## Zero-checksum ingress boundary

`--zero-udp-checksum` lets a Linux sender send authenticated IPv4 BER requests
with a zero UDP checksum; see
[zero-checksum transmission](usage.md#zero-checksum-ber-transmission). It is
off by default, rejected in open mode, and keeps base and TLV HMACs and receive
checksum validation. There is no bidirectional zero-checksum mode and no IPv6
support: the
[BER draft §3](https://www.ietf.org/archive/id/draft-ietf-bpm-stamp-ber-02.txt#section-3)
excludes IPv6 under RFC 8200. The pnet capture backend rejects zero UDP
checksums in both families.

On the receive side, the tested profile is a Linux IPv4 nix reflector run with
`--strict-packets --session-admission provisioned --drop-replayed --tlv-mode echo`,
an exact `--reflector-session SSID,SOURCE,DESTINATION` and `--hwtstamp off`.
The raw-wire [fixture](../tests/zero_checksum_test.rs) sends checksum-zero
requests in open, keyed-open and authenticated modes, with valid and invalid
nonzero-checksum controls.

Four opt-in reflector options can reject damaged requests before session
allocation, activity updates, receive counting or replay classification.

- `--validate-base-fields` rejects incomplete bases, zero Error Estimate
  multipliers and out-of-range PTP nanoseconds; see
  [base-field validation](usage.md#base-field-validation).
- [`--max-timestamp-skew-ms`](usage.md#timestamp-skew-limit) includes those
  checks and bounds the absolute difference between T1 and T2 on listeners
  where sender and reflector clocks share a UTC timescale.
- `--validate-tlv-framing` rejects incomplete outer TLVs and incomplete
  children of the known containers (Location, Timestamp Information, Return
  Path, Type 12 and BER); see
  [TLV framing admission](usage.md#tlv-framing-admission).
- [`--strict-tlv-admission`](usage.md#strict-tlv-admission) includes framing
  checks, validation of known fields and BER metadata, and verification of
  supplied or required TLV signatures.

Raw-wire tests send validly signed zero-checksum requests that each option
must reject, both before a session exists and after. The strict TLV test
also sends a correctly framed short pattern and an unverifiable signature
with valid nonzero checksums. Reusing the rejected sequence succeeds with
four flipped padding bits. The reply reports four errors and repairs the
padding. Default listeners retain the normal M and I replies.

The timestamp test repeats stale and future requests with zero and valid
nonzero UDP checksums, then reuses each rejected sequence number with a
fresh timestamp. A timely reordered packet still passes.

For the combined profile, add
[`--strict-replay-admission`](usage.md#strict-replay-admission) and
`--max-timestamp-skew-ms 10000` to the provisioned listener above.
Choose the tolerance for your actual clocks and path delay. Strict replay
admission includes base-field and strict TLV checks and takes precedence
over `--drop-replayed`. A normal UDP socket cannot see the incoming UDP
checksum, so the checks apply to every request.

The combined test admits sequence wrap and unseen packets up to 31
positions late. It rejects duplicates and packets 32 positions late with
zero and valid nonzero checksums. Rejections leave activity, session
counters, Follow-Up state and BER sample counts unchanged. Separate
receiver tests verify the single U-flagged reply for Type 12 ordering errors.

The `ber-3-zero-udp` row covers both roles and remains Partial. The raw
tests cover strict request admission on the Linux IPv4 nix reflector.
They do not establish equivalent validation of unauthenticated
zero-checksum replies at the sender. Even with the strict reflector,
sequence gaps, reordering and timestamps inside the tolerance can
look valid even after corruption. Received MBZ fields are ignored as
[RFC 8762](https://www.rfc-editor.org/rfc/rfc8762.html#section-4.2) requires.
Only Extra Padding produces BER samples; corrupting an authenticated base
field is tested as an authentication drop. These loopback tests say nothing
about physical links, FEC or NIC error capture.

## Conformance diagnostics

The reflector counts the local reasons it sets C on a BER TLV. A counter
advances once per reason per datagram, after a complete successful UDP send.
Burst copies count separately; failed or partial sends, cancelled work and
suppressed replies count nothing. An MTU retry starts again from the template's
reasons, so a failed trimmed attempt does not label a later untrimmed reply.

| Reason | Meaning |
| --- | --- |
| `missing_padding` | Processed BER has no Extra Padding TLV. |
| `duplicate_padding` | More than one Extra Padding TLV is present. |
| `duplicate_ber` | More than one BER TLV is present. |
| `short_ber_value` | Recognized BER value is shorter than eight bytes (M+C), including when a later HMAC failure adds I. |
| `duplicate_pattern` | More than one known pattern sub-TLV is encountered. |
| `short_pattern` | The pattern sub-TLV declares fewer than four bytes. |
| `empty_padding` | An Extra Padding TLV in the request has no value bytes. |
| `padding_misaligned` | Padding length is not a whole number of patterns. |
| `padding_resized` | A clamp or pattern alignment changes the padding size the reflector would otherwise send. |
| `type12_nonconformant` | The reflector also applies a Type 12 C flag to BER, including limits that leave padding unchanged. |

One datagram can raise several reasons, but the same reason counts once.
Validation stops at the first malformed child, so additional problems in the
unprocessed values may go unreported. A C flag copied from the peer in a
known container counts separately as `peer_c_preserved`. It never admits a
BER sample or implies a local fault.

Counts are lifetime totals for the reflector, kept across session expiry, under
`counters.ber_conformance` in [control status](control-plane.md#status).
With runtime metrics, Prometheus exposes
`stamp_reflector_ber_conformance_total` with only the fixed `reason` label.
Each reason is logged on its first, tenth, hundredth and every later
power-of-ten occurrence. Messages contain the reason and its total, never
packet values, keys, addresses or session identifiers. Type 12, reflected-header
and CoS reasons have their own counters, described in
[control status](control-plane.md#status).

## Interoperability

No other maintained application has completed a BER exchange with
stamp-suite in this format. Teaparty was built and run only as a black-box
peer; none of its code, tests or comments were used.

- The commit the draft lists,
  [`592558a`](https://github.com/cerfcast/teaparty/commit/592558a38dbcf9b273acb2a2fe8ab0d8f16d0709),
  sends Extra Padding followed by separate four-byte Types 9 (count) and 10
  (pattern), which RFC 9503 assigns to other TLVs
  ([captures](../tests/fixtures/residual-ber/teaparty-592558a.json)).
- Its main branch on 9 November 2026,
  [`7fb2bde`](https://github.com/cerfcast/teaparty/commit/7fb2bdea48d42875e3237b97718f3c2149995b40),
  sends separate Type 241 (four-byte count) and Type 240 (pattern) TLVs
  ([captures](../tests/fixtures/residual-ber/teaparty-7fb2bde.json)).

Neither uses the combined value of the current draft. Cisco IOS XR 26.1.1, the
other implementation the draft names, was not available for testing.

## Evidence

- [Hand-encoded values](../tests/fixtures/residual-ber/values.json) taken from
  the draft's field diagrams, with tests for byte order, omitted and explicit
  patterns, zero burst, unknown sub-TLVs, truncation, duplicates and length
  limits. The `residual_ber_value` fuzz target is seeded from them.
- An independent Python peer, `scripts/interop_ber.py`, which CI runs against
  both build profiles. Each runs 60 loopback cases in both roles,
  [18 Type 12 cases](testing-interop.md#paced-type-12-ber-replies) and
  [24 sender cases on a virtual link](testing-interop.md#automatic-ber-padding-on-a-virtual-link).
  The initial loopback run found a signing defect in stateful BER error
  replies, since fixed.
- [Virtual bond captures](testing-netns.md#ber-isolation-on-bond-members)
  show how the sender separates forward errors, reverse errors and loss
  for micro-sessions sharing a UDP port pair. Hardware can discard a frame
  before STAMP sees its padding, leaving its error count unknown.
- The [BER conformance matrix](conformance/draft-stamp-ber.md), which records
  four Partial rows covering zero-checksum validation, platform MTU support,
  Type 12 sizing and pacing, and physical LAG members.
