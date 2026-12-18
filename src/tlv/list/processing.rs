//! In-place reflector updates for `TlvList`.

use crate::ber::{xor_popcount_and_max_burst, BerConformanceErrors, BerConformanceReason, Pattern};
use crate::tlv::core::{
    RawTlv, TlvFlags, TlvSpan, TlvType, ACCESS_REPORT_TLV_VALUE_SIZE, COS_TLV_VALUE_SIZE,
    DIRECT_MEASUREMENT_TLV_VALUE_SIZE, FOLLOW_UP_TELEMETRY_TLV_VALUE_SIZE,
    LOCATION_TLV_MIN_VALUE_SIZE, REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL,
    REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE, TIMESTAMP_INFO_TLV_VALUE_SIZE, TLV_HEADER_SIZE,
};
use crate::tlv::{
    ClassOfServiceTlv, DestinationNodeAddressTlv, LocationDisclosure, LocationSubType,
    MicroSessionIdTlv, PacketAddressInfo, ReflectedControlTlv, ReturnPathAction, ReturnPathTlv,
    SegmentList, SyncSource, TimestampMethod, TlvConformanceErrors, TlvConformanceReason,
    TlvFrames, TypedTlv, RESIDUAL_BER_FIXED_VALUE_SIZE, RESIDUAL_BER_MIN_PATTERN_SIZE,
    RESIDUAL_BER_PATTERN_SUBTLV_TYPE,
};

use super::TlvList;

/// Result of matching a Destination Node Address TLV (RFC 9503 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationNodeAddressOutcome {
    /// No Destination Node Address TLV was present.
    Absent,
    /// The TLV named one of the reflector's own addresses. RFC 9503 §3: "it
    /// SHOULD be used as the Source Address in the IP header of the reply test
    /// packet".
    Matched(std::net::IpAddr),
    /// The TLV named an address that is not ours; the echoed TLV carries the
    /// U-flag and there is nothing to pin.
    Unmatched,
}

impl DestinationNodeAddressOutcome {
    /// The address to pin as the reply's source, if any.
    #[must_use]
    pub fn pinned_source(self) -> Option<std::net::IpAddr> {
        match self {
            Self::Matched(addr) => Some(addr),
            Self::Absent | Self::Unmatched => None,
        }
    }

    #[cfg(test)]
    /// True unless a TLV was present and named an address that is not ours.
    #[must_use]
    pub fn matched_or_absent(self) -> bool {
        !matches!(self, Self::Unmatched)
    }
}

impl TlvList {
    /// Calls `f` once on each processable non-HMAC owner for which `pred`
    /// returns true. See [`RawTlv::is_processable`].
    fn for_each_matching_tlv(
        &mut self,
        mut pred: impl FnMut(&RawTlv) -> bool,
        mut f: impl FnMut(&mut RawTlv),
    ) {
        for tlv in self.non_hmac_tlvs_mut() {
            if tlv.is_processable() && pred(tlv) {
                f(tlv);
            }
        }
    }

    /// Extracts the requested DSCP1/ECN1 from the first CoS TLV, when that
    /// TLV is processable and valid.
    #[must_use]
    pub fn get_cos_request(&self) -> Option<(u8, u8)> {
        let tlv = self
            .non_hmac_tlvs()
            .iter()
            .find(|tlv| tlv.tlv_type == TlvType::ClassOfService)
            .filter(|tlv| tlv.is_processable())?;
        let cos = ClassOfServiceTlv::from_raw(tlv).ok()?;
        Some((cos.dscp1, cos.ecn1))
    }

    /// Updates CoS DSCP2/EC2 from ingress metadata and RPD/RPE from the reply
    /// policy (RFC 8972 §4.4, erratum 8199; draft-ietf-bpm-stamp-cos-ecn-00 §3.2).
    /// Preserves requested DSCP1/EC1, zeroes the Reserved bits, and mutates
    /// without allocation.
    ///
    /// `policy_rejected` sets RPD for DSCP1 rejection. `reply_ecn_applied` selects
    /// RPE=0b11 (applied) or 0b10 (unable). For 0b10, the backend must also force
    /// the reply IP header to Not-ECT via `reply_wire_tos` or `cos_unable_fallback_tos`.
    pub fn update_cos_tlvs(
        &mut self,
        received_dscp: u8,
        received_ecn: u8,
        policy_rejected: bool,
        reply_ecn_applied: bool,
    ) {
        self.for_each_matching_tlv(
            |tlv| tlv.tlv_type == TlvType::ClassOfService && tlv.value.len() == COS_TLV_VALUE_SIZE,
            |tlv| {
                Self::update_cos_value_in_place(
                    &mut tlv.value,
                    received_dscp,
                    received_ecn,
                    policy_rejected,
                    reply_ecn_applied,
                );
            },
        );
    }

    /// draft-ietf-bpm-stamp-cos-ecn-00: a third locally admitted DSCP requires C.
    pub(crate) fn mark_cos_dscp_fallback(&mut self) {
        self.for_each_matching_tlv(
            |tlv| tlv.tlv_type == TlvType::ClassOfService && tlv.value.len() == COS_TLV_VALUE_SIZE,
            |tlv| tlv.set_conformant_reflected(),
        );
    }

    /// Updates CoS TLV value bytes in-place.
    ///
    /// Modifies DSCP2/EC2/RPD/RPE without allocating a new value buffer,
    /// preserving the sender's DSCP1/EC1 bits. Assumes value is exactly
    /// `COS_TLV_VALUE_SIZE` (4) bytes.
    #[inline]
    fn update_cos_value_in_place(
        value: &mut [u8],
        received_dscp: u8,
        received_ecn: u8,
        policy_rejected: bool,
        reply_ecn_applied: bool,
    ) {
        // Byte 0: keep DSCP1 (bits 7:2), write DSCP2's upper 2 bits.
        value[0] = (value[0] & 0xFC) | ((received_dscp >> 4) & 0x03);

        // Byte 1: DSCP2's lower 4 bits | EC2 | RPD.
        let rpd = if policy_rejected { 0b01 } else { 0b00 };
        value[1] = ((received_dscp & 0x0F) << 4) | ((received_ecn & 0x03) << 2) | rpd;

        // Byte 2: keep EC1 (bits 7:6), write RPE, zero Reserved (bits 3:0).
        // Byte 3 is Reserved; reserved bits MUST be zeroed on transmission
        // (RFC 8972 §4.4, draft-ietf-bpm-stamp-cos-ecn-00 §3.1).
        let rpe = if reply_ecn_applied { 0b11 } else { 0b10 };
        value[2] = (value[2] & 0xC0) | (rpe << 4);
        value[3] = 0;
    }

    #[cfg(test)]
    /// Fills all Timestamp Information fields with reflector clock metadata
    /// (RFC 8972 §4.3). Ingress describes T2; egress describes T3.
    /// Report the methods separately because they can differ. Sender values are
    /// replaced, as requests must zero all four bytes (RFC 8972 §4.3).
    pub fn update_timestamp_info_tlvs(
        &mut self,
        sync_src: SyncSource,
        ingress_method: TimestampMethod,
        egress_method: TimestampMethod,
    ) {
        self.update_timestamp_info_tlvs_with_sources(
            sync_src,
            ingress_method,
            sync_src,
            egress_method,
        );
    }

    /// Report the separately disciplined ingress and egress clocks.
    pub fn update_timestamp_info_tlvs_with_sources(
        &mut self,
        ingress_source: SyncSource,
        ingress_method: TimestampMethod,
        egress_source: SyncSource,
        egress_method: TimestampMethod,
    ) {
        let ingress_byte = ingress_method.to_byte();
        let egress_byte = egress_method.to_byte();
        self.for_each_matching_tlv(
            |tlv| {
                tlv.tlv_type == TlvType::TimestampInfo
                    && tlv.value.len() >= TIMESTAMP_INFO_TLV_VALUE_SIZE
            },
            |tlv| {
                tlv.value[0] = ingress_source.to_byte();
                tlv.value[1] = ingress_byte;
                tlv.value[2] = egress_source.to_byte();
                tlv.value[3] = egress_byte;
            },
        );
    }

    /// Updates Direct Measurement TLVs with the reflector's packet counters.
    ///
    /// Per RFC 8972 §4.5, the Session-Reflector fills `R_RxC` and `R_TxC`
    /// (bytes 4-11 of the value) while preserving `S_TxC` (bytes 0-3).
    pub fn update_direct_measurement_tlvs(&mut self, rx_count: u32, tx_count: u32) {
        let rx_bytes = rx_count.to_be_bytes();
        let tx_bytes = tx_count.to_be_bytes();
        self.for_each_matching_tlv(
            |tlv| {
                tlv.tlv_type == TlvType::DirectMeasurement
                    && tlv.value.len() == DIRECT_MEASUREMENT_TLV_VALUE_SIZE
            },
            |tlv| {
                tlv.value[4..8].copy_from_slice(&rx_bytes);
                tlv.value[8..12].copy_from_slice(&tx_bytes);
            },
        );
    }

    /// Updates Location TLVs with the observed packet address information.
    ///
    /// Per RFC 8972 §4.2, the Session-Reflector fills in the ports and adds
    /// sub-TLVs for the source and destination IP addresses it observed,
    /// subject to `policy`, the operator-managed field-disclosure control of
    /// §4.2.2 (see [`LocationDisclosure`]).
    pub fn update_location_tlvs(&mut self, info: &PacketAddressInfo, policy: LocationDisclosure) {
        self.for_each_matching_tlv(
            |tlv| {
                tlv.tlv_type == TlvType::Location && tlv.value.len() >= LOCATION_TLV_MIN_VALUE_SIZE
            },
            |tlv| Self::update_location_value_in_place(&mut tlv.value, info, policy),
        );
    }

    /// Updates Location ports and request sub-TLVs in place (RFC 8972 §4.2/§4.2.2).
    /// Generic requests become specific responses: Source IP 7→8/9,
    /// Destination IP 4→5/6, Source MAC 1→2/3. Each retains its original size.
    ///
    /// Unknown sub-TLVs keep their bytes and get U set. Invalid lengths get M set
    /// and stop sub-TLV processing. Preserve trailing bytes and the total TLV length.
    fn update_location_value_in_place(
        value: &mut [u8],
        info: &PacketAddressInfo,
        policy: LocationDisclosure,
    ) {
        // Ports always fit: callers only invoke this for values that are
        // already >= LOCATION_TLV_MIN_VALUE_SIZE (4 octets). A port the
        // disclosure policy withholds is left as zeroes per §4.2.2's "MAY
        // leave some fields unreported by filling them with zeroes".
        if policy.dst_port {
            value[0..2].copy_from_slice(&info.dst_port.to_be_bytes());
        } else {
            value[0..2].fill(0);
        }
        if policy.src_port {
            value[2..4].copy_from_slice(&info.src_port.to_be_bytes());
        } else {
            value[2..4].fill(0);
        }

        let mut offset = LOCATION_TLV_MIN_VALUE_SIZE;
        while offset + TLV_HEADER_SIZE <= value.len() {
            let Some(sub) = TlvSpan::at(value, offset) else {
                // The header fits, so the sub-TLV runs past the end of the
                // value. RFC 8972 §4 M-flag rule: mark it malformed and stop.
                set_sub_tlv_flag(&mut value[offset..], LocationSubFlag::Malformed);
                break;
            };
            let end = sub.end();
            if Self::answer_location_sub_tlv(&mut value[offset..end], info, policy)
                == LocationSubOutcome::Malformed
            {
                // §4: processing of extension TLVs MUST stop; the remainder is
                // copied verbatim (it is left untouched by the in-place edit).
                break;
            }
            offset = end;
        }
    }

    /// Answers a single Location sub-TLV in place (its slice spans the 4-octet
    /// header and value). Returns the outcome so the caller can stop on a
    /// malformed sub-TLV per RFC 8972 §4.
    fn answer_location_sub_tlv(
        sub: &mut [u8],
        info: &PacketAddressInfo,
        policy: LocationDisclosure,
    ) -> LocationSubOutcome {
        let sub_type = LocationSubType::from_byte(sub[1]);
        let vlen = sub.len() - TLV_HEADER_SIZE;

        // A recognized type whose Length is not the RFC-mandated value is
        // malformed (RFC 8972 §4: "the Length field value is not valid for the
        // particular type").
        if let Some(expected) = sub_type.mandated_value_len() {
            if vlen != expected {
                set_sub_tlv_flag(sub, LocationSubFlag::Malformed);
                return LocationSubOutcome::Malformed;
            }
        }

        match sub_type {
            LocationSubType::SourceMac => {
                // §4.2.2: an EUI-48 source MAC is copied into a Source EUI-48
                // answer. Without one (the nix backend has no link layer) the
                // answer is Source EUI-64 with the field zeroed.
                if !policy.src_mac {
                    Self::suppress_sub_tlv_answer(sub);
                    return LocationSubOutcome::Answered;
                }
                sub[TLV_HEADER_SIZE..].fill(0);
                match info.src_mac {
                    Some(mac) => {
                        sub[1] = LocationSubType::SourceEui48.to_byte();
                        sub[TLV_HEADER_SIZE..TLV_HEADER_SIZE + 6].copy_from_slice(&mac);
                    }
                    None => sub[1] = LocationSubType::SourceEui64.to_byte(),
                }
                set_sub_tlv_flag(sub, LocationSubFlag::Answered);
                LocationSubOutcome::Answered
            }
            LocationSubType::DestinationIp => {
                if policy.dst_ip {
                    Self::write_ip_sub_tlv_answer(sub, info.dst_addr, true);
                } else {
                    Self::suppress_sub_tlv_answer(sub);
                }
                LocationSubOutcome::Answered
            }
            LocationSubType::SourceIp => {
                if policy.src_ip {
                    Self::write_ip_sub_tlv_answer(sub, info.src_addr, false);
                } else {
                    Self::suppress_sub_tlv_answer(sub);
                }
                LocationSubOutcome::Answered
            }
            // Any other type (including the specific answer types, which a
            // Session-Sender is not expected to request) is not a generic
            // request we can act on: echo it and set the U flag (RFC 8972 §4
            // unrecognized-TLV rule).
            _ => {
                set_sub_tlv_flag(sub, LocationSubFlag::Unrecognized);
                LocationSubOutcome::Unrecognized
            }
        }
    }

    /// Zeroes a withheld field without changing its generic request type
    /// (RFC 8972 §4.2.2). Choosing an IPv4/IPv6 response type would disclose
    /// the address family even with a zeroed value.
    fn suppress_sub_tlv_answer(sub: &mut [u8]) {
        sub[TLV_HEADER_SIZE..].fill(0);
        set_sub_tlv_flag(sub, LocationSubFlag::Answered);
    }

    /// Writes a generic Destination/Source IP request answer in place, choosing
    /// the IPv4 or IPv6 specific type from the observed address family and
    /// zeroing the MBZ tail (RFC 8972 §4.2.1/§4.2.2). `sub` spans the 4-octet
    /// header plus a validated 16-octet value.
    fn write_ip_sub_tlv_answer(sub: &mut [u8], addr: std::net::IpAddr, is_dest: bool) {
        match addr {
            std::net::IpAddr::V4(a) => {
                sub[1] = if is_dest {
                    LocationSubType::DestinationIpv4.to_byte()
                } else {
                    LocationSubType::SourceIpv4.to_byte()
                };
                let body = &mut sub[TLV_HEADER_SIZE..];
                body[..4].copy_from_slice(&a.octets());
                body[4..].fill(0);
            }
            std::net::IpAddr::V6(a) => {
                sub[1] = if is_dest {
                    LocationSubType::DestinationIpv6.to_byte()
                } else {
                    LocationSubType::SourceIpv6.to_byte()
                };
                sub[TLV_HEADER_SIZE..].copy_from_slice(&a.octets());
            }
        }
        set_sub_tlv_flag(sub, LocationSubFlag::Answered);
    }

    /// Updates Follow-Up Telemetry (RFC 8972 §4.7).
    /// `Some` reports the previous stateful reflection; `None` zeroes
    /// sequence/timestamp for stateless mode.
    /// Invalid-length TLVs also zero any present sequence/timestamp bytes
    /// (erratum 8339); length validation sets M separately.
    pub fn update_follow_up_telemetry_tlvs(
        &mut self,
        reflection: Option<(u32, u64)>,
        mode: TimestampMethod,
    ) {
        let mode_byte = mode.to_byte();
        // Not `for_each_matching_tlv`: an invalid-length TLV carries M and
        // must still have its fields zeroed (erratum 8339).
        for tlv in self.non_hmac_tlvs_mut() {
            if tlv.tlv_type != TlvType::FollowUpTelemetry
                || tlv.is_unrecognized()
                || tlv.is_integrity_failed()
            {
                continue;
            }
            {
                let valid_len =
                    !tlv.is_malformed() && tlv.value.len() == FOLLOW_UP_TELEMETRY_TLV_VALUE_SIZE;
                match reflection {
                    // Stateful mode + well-formed TLV: report the previous
                    // reflection's seq/timestamp/method.
                    Some((last_seq, last_ts)) if valid_len => {
                        tlv.value[0..4].copy_from_slice(&last_seq.to_be_bytes());
                        tlv.value[4..12].copy_from_slice(&last_ts.to_be_bytes());
                        tlv.value[12] = mode_byte;
                    }
                    // Stateless mode OR invalid length (RFC 8972 §4.7): zero
                    // the Sequence Number and Follow-Up Timestamp fields (the
                    // first 12 octets), clamped to whatever the value holds.
                    _ => {
                        let end = tlv.value.len().min(12);
                        tlv.value[..end].fill(0);
                    }
                }
                if valid_len {
                    // Reserved is zero on every processed well-formed reply,
                    // including stateless mode and the first stateful reply.
                    tlv.value[13..16].fill(0);
                }
            }
        }
    }

    /// Normalize reserved fields on valid Access Reports and mark other IDs
    /// unrecognized (only IDs 1 and 2 are valid).
    /// (RFC 8972 §4.6). U makes the sender skip the report (§4) while preserving
    /// the echoed bytes and symmetric packet size (RFC 8762 §4.3/§4.6).
    /// Invalid lengths are handled separately by the M-flag validator.
    pub fn discard_invalid_access_report_tlvs(&mut self) {
        self.for_each_matching_tlv(
            |tlv| {
                tlv.tlv_type == TlvType::AccessReport
                    && tlv.value.len() == ACCESS_REPORT_TLV_VALUE_SIZE
            },
            |tlv| match tlv.value[0] >> 4 {
                1 | 2 => {
                    // Ignore received Resv/Reserved while echoing ID and Return
                    // Code. Unprocessed/error echoes keep their original value.
                    tlv.value[0] &= 0xf0;
                    tlv.value[2..4].fill(0);
                }
                _ => tlv.set_unrecognized(),
            },
        );
    }

    /// Processes Destination Node Address TLVs per RFC 9503 §3.
    ///
    /// Finds the first Destination Node Address TLV and checks if the address
    /// matches one of the reflector's local addresses. If not, sets the U-flag.
    ///
    /// Returns the outcome, which carries the matched address: RFC 9503 §3 says
    /// it SHOULD become the reply's IP source address, so the send path needs it
    /// and not merely a yes/no.
    pub fn process_destination_node_address(
        &mut self,
        local_addrs: &[std::net::IpAddr],
    ) -> DestinationNodeAddressOutcome {
        let mut outcome = DestinationNodeAddressOutcome::Absent;

        // The non-HMAC prefix retains encounter order.
        for tlv in self.non_hmac_tlvs_mut() {
            if tlv.tlv_type == TlvType::DestinationNodeAddress {
                if !tlv.is_processable() {
                    break;
                }
                if let Ok(dna) = DestinationNodeAddressTlv::from_raw(tlv) {
                    if local_addrs.contains(&dna.address) {
                        outcome = DestinationNodeAddressOutcome::Matched(dna.address);
                    } else {
                        tlv.set_unrecognized();
                        outcome = DestinationNodeAddressOutcome::Unmatched;
                    }
                }
                break;
            }
        }

        outcome
    }

    /// Processes the first Return Path TLV (RFC 9503 §4).
    /// Uses `sender_port` for alternate-address replies. When `allow_alternate`
    /// is false, Return Address requests get U set and replies use the packet source.
    /// `ingress_ifindex` is the arrival interface when the reply can be pinned
    /// to it; without it a same-link request gets U.
    pub fn process_return_path(
        &mut self,
        sender_port: u16,
        allow_alternate: bool,
        ingress_ifindex: Option<u32>,
    ) -> ReturnPathAction {
        // Find the first Return Path TLV
        let rp_idx = self
            .non_hmac_tlvs()
            .iter()
            .position(|tlv| tlv.tlv_type == TlvType::ReturnPath);

        let Some(idx) = rp_idx.filter(|&i| self.non_hmac_tlvs()[i].is_processable()) else {
            return ReturnPathAction::Normal;
        };

        if let Err(offset) =
            ReturnPathTlv::reflect_child_flags(&mut self.non_hmac_tlvs_mut()[idx].value)
        {
            let raw = &mut self.non_hmac_tlvs_mut()[idx];
            raw.set_malformed();
            raw.set_unrecognized();
            if raw.value.len().saturating_sub(offset) >= TLV_HEADER_SIZE {
                raw.value[offset] = crate::tlv::TlvFlags::M;
            }
            return ReturnPathAction::Normal;
        }

        let Ok(rp) = ReturnPathTlv::from_raw(&self.non_hmac_tlvs()[idx]) else {
            // A Return Path TLV that does not parse gets U.
            self.non_hmac_tlvs_mut()[idx].set_unrecognized();

            return ReturnPathAction::Normal;
        };

        // RFC 9503 §4.1.1: only Control Code bit 0 (reply request) is
        // meaningful; the remaining bits are reserved and ignored.
        if let Some(cc) = rp.get_control_code() {
            if cc & 1 == 0 {
                return ReturnPathAction::SuppressReply;
            }
            // Bit 0 requests a reply on the incoming link (RFC 9503 §4.1.1).
            // The send path sets U if pinning the interface fails.
            return match ingress_ifindex {
                Some(index) => ReturnPathAction::SameLink(index),
                None => {
                    self.set_return_path_u_flag();
                    ReturnPathAction::Normal
                }
            };
        }

        // A Return Address and a segment list may be combined (RFC 9503 §4.1).
        let destination = match rp.get_return_address() {
            Some(addr) if allow_alternate => Some(std::net::SocketAddr::new(addr, sender_port)),
            Some(_) => {
                // Redirection not permitted (default): signal "unsupported"
                // with U and reply to the packet source. Otherwise an
                // unauthenticated peer could aim replies, and any Type-12
                // amplification, at an arbitrary victim.
                self.set_return_path_u_flag();
                return ReturnPathAction::Normal;
            }
            None => None,
        };

        match rp.first_segment_list() {
            // The send path attempts SRH forwarding and sets U on fallback
            // (RFC 9503 §4, RFC 8754).
            Some(SegmentList::Srv6(sids)) => ReturnPathAction::Srv6Forward { sids, destination },
            // SR-MPLS cannot be sent from a userspace UDP socket.
            Some(SegmentList::SrMpls) => {
                self.set_return_path_u_flag();
                ReturnPathAction::UnsupportedSr
            }
            Some(SegmentList::Invalid) => {
                self.set_return_path_u_flag();
                ReturnPathAction::Normal
            }
            None => match destination {
                Some(destination) => ReturnPathAction::AlternateAddress(destination),
                None => {
                    // No usable sub-TLV.
                    self.set_return_path_u_flag();
                    ReturnPathAction::Normal
                }
            },
        }
    }

    /// Sets the U-flag on the first Return Path owner.
    ///
    /// Public so the receiver can flag the Return Path TLV in the
    /// RFC 10052 §4.3 conflict case (no-reply
    /// control code combined with a non-zero Reflected Test Packet Control
    /// TLV).
    pub fn set_return_path_u_flag(&mut self) {
        for tlv in self.non_hmac_tlvs_mut() {
            if tlv.tlv_type == TlvType::ReturnPath {
                tlv.set_unrecognized();
                break;
            }
        }
    }

    /// Processes Micro-session ID TLVs per RFC 9534 §3.2.
    ///
    /// For each Micro-session ID TLV:
    /// - Validates that if `reflector_micro_session_id` is non-zero, it matches
    ///   `reflector_member_link_id` (returns `false` on mismatch → packet discarded)
    /// - Echoes the sender's micro-session ID unchanged
    /// - Sets the reflector's micro-session ID to `reflector_member_link_id`
    ///
    /// Indexed wire views observe the same mutation.
    ///
    /// Returns `true` if all validations pass, `false` if a mismatch was found.
    pub fn update_micro_session_id_tlvs(&mut self, reflector_member_link_id: u16) -> bool {
        Self::apply_micro_session_id(self.non_hmac_tlvs_mut(), reflector_member_link_id)
    }

    /// Writes Reflector Micro-session ID 0 into every processable
    /// Micro-session ID TLV, for a reflector with no member link identifier.
    ///
    /// RFC 9534 §3.2: the reflector "MUST put the Sender and Reflector member
    /// link identifiers that are associated with the micro STAMP session" in
    /// the reply. Without a configured identifier none is associated, so the
    /// field carries zero, the value a sender uses for an unknown identifier,
    /// rather than echoing the identifier the sender asked for. The sender
    /// then cannot mistake the echo for a validated reflector ID. The Sender
    /// Micro-session ID is echoed unchanged.
    ///
    /// Returns `true` if any Micro-session ID TLV was present.
    pub fn clear_micro_session_reflector_ids(&mut self) -> bool {
        let mut found = false;
        for tlv in self
            .non_hmac_tlvs_mut()
            .iter_mut()
            .filter(|tlv| tlv.is_processable() && tlv.tlv_type == TlvType::MicroSessionId)
        {
            let Ok(msid) = MicroSessionIdTlv::from_raw(tlv) else {
                continue;
            };
            found = true;
            tlv.value = MicroSessionIdTlv::new(msid.sender_micro_session_id, 0)
                .to_raw()
                .value;
        }
        found
    }

    /// Returns the first Reflected Test Packet Control TLV request, if present.
    ///
    /// Per RFC 10052 §3, only the first occurrence is
    /// honoured; duplicates are ignored.
    #[must_use]
    pub fn get_reflected_control_request(&self) -> Option<ReflectedControlTlv> {
        let tlv = self
            .non_hmac_tlvs()
            .iter()
            .find(|tlv| tlv.tlv_type == TlvType::ReflectedControl)
            .filter(|tlv| tlv.is_processable())?;
        ReflectedControlTlv::from_raw(tlv).ok()
    }

    /// Marks the first Reflected Test Packet Control TLV with U when its request
    /// cannot be honored, including a conflicting no-reply Return Path control
    /// (RFC 10052 §4.3).
    /// Address Group mismatches (§3.1.1/§3.1.2) instead drop the packet.
    pub fn set_reflected_control_u_flag(&mut self) {
        for tlv in self.non_hmac_tlvs_mut() {
            if tlv.tlv_type == TlvType::ReflectedControl {
                tlv.set_unrecognized();
                break;
            }
        }
    }

    /// Marks the first Reflected Test Packet Control TLV with the C flag
    /// (Conformant Reflected Packet, RFC 10052 §3).
    /// Call this when the reflector cannot fully honour the request
    /// (MTU exceeded, rate/volume cap, or local policy).
    ///
    /// The serialized wire view refers to this same owner.
    pub fn set_reflected_control_c_flag(&mut self) {
        for tlv in self.non_hmac_tlvs_mut() {
            if tlv.tlv_type == TlvType::ReflectedControl {
                tlv.set_conformant_reflected();
                break;
            }
        }
    }

    /// Length validation generates short-value C before HMAC verification.
    /// A later I flag does not erase that local structural failure; recording
    /// it does not interpret or validate any protected payload bytes.
    pub(crate) fn short_ber_conformance_errors(&self) -> BerConformanceErrors {
        let mut reasons = BerConformanceErrors::default();
        if self.non_hmac_tlvs().iter().any(|t| {
            t.tlv_type == TlvType::ResidualBer
                && t.flags.conformant_reflected
                && !t.flags.unrecognized
                && t.value.len() < RESIDUAL_BER_FIXED_VALUE_SIZE
        }) {
            reasons.insert(BerConformanceReason::ShortBerValue);
        }
        reasons
    }

    /// Validate BER before measuring or repairing padding (BPM BER-02 §§4, 5.3.2).
    /// Call only after HMAC admission, before other semantic TLV processing.
    pub fn process_ber(&mut self) -> BerConformanceErrors {
        self.measure_ber(&Pattern::Default).0
    }

    pub(crate) fn has_ber(&self) -> bool {
        self.has_ber
    }

    /// Return the original forward result before reply padding can change.
    pub(crate) fn measure_ber(
        &mut self,
        fallback: &Pattern,
    ) -> (BerConformanceErrors, Option<crate::ber::Sample>) {
        let mut reasons = BerConformanceErrors::default();
        if !self.has_ber {
            return (reasons, None);
        }
        let mut ber = None;
        let mut padding = None;
        let mut pattern = None;
        let mut stopped = false;
        let mut unknown_child = false;
        // The non-HMAC prefix retains encounter order, including padding that
        // followed the HMAC on the wire. The HMAC itself is signed separately.
        for (i, tlv) in self.non_hmac_tlvs_mut().iter_mut().enumerate() {
            if stopped {
                tlv.clear_reflector_flags();
                tlv.set_unrecognized();
            }
            match tlv.tlv_type {
                TlvType::ResidualBer => {
                    if ber.is_some() {
                        reasons.insert(BerConformanceReason::DuplicateBer);
                    }
                    if tlv.is_processable() {
                        ber.get_or_insert(i);
                        match validate_ber_children(tlv, &mut reasons, &mut unknown_child) {
                            Ok(range) => pattern = range,
                            Err(()) => stopped = true,
                        }
                    }
                }
                TlvType::ExtraPadding => {
                    if padding.replace(i).is_some() {
                        reasons.insert(BerConformanceReason::DuplicatePadding);
                    }
                    if tlv.value.is_empty() {
                        reasons.insert(BerConformanceReason::EmptyPadding);
                    }
                }
                _ => {}
            }
        }
        let Some(ber) = ber else {
            // No admitted BER owner, e.g. after an earlier malformed TLV.
            return (BerConformanceErrors::default(), None);
        };
        let Some(padding) = padding.filter(|_| reasons.is_empty()) else {
            if padding.is_none() {
                reasons.insert(BerConformanceReason::MissingPadding);
            }
            self.mark_ber_tlvs_nonconformant();
            return (reasons, None);
        };
        if stopped || !self.non_hmac_tlvs()[padding].is_processable() {
            return (reasons, None);
        }
        let (raw, pad) = ber_and_padding_mut(self.non_hmac_tlvs_mut(), ber, padding);
        let pattern = pattern.map_or_else(|| fallback.bytes(), |r| &raw.value[r]);
        if !pad.value.len().is_multiple_of(pattern.len()) {
            raw.set_conformant_reflected();
            reasons.insert(BerConformanceReason::PaddingMisaligned);
            return (reasons, None);
        }
        let (count, burst) = xor_popcount_and_max_burst(&pad.value, pattern);
        fill_with_pattern(&mut pad.value, pattern);
        raw.value[..4].copy_from_slice(&count.to_be_bytes());
        raw.value[4..8].copy_from_slice(&burst.to_be_bytes());
        // Unknown children are echoed with U. Preserve the existing wire
        // repair, but exclude the measurement from the local data model.
        let sample =
            (!unknown_child).then(|| crate::ber::Sample::measured(pad.value.len(), count, burst));
        (reasons, sample)
    }

    /// Add locally generated Type 12 padding, including an empty TLV when
    /// exactly the header fits. A smaller nonzero gap cannot encode a TLV.
    pub(crate) fn add_reply_padding(&mut self, budget: usize) -> bool {
        let Some(len) = budget.checked_sub(TLV_HEADER_SIZE) else {
            return budget == 0;
        };
        let mut pad = crate::tlv::ExtraPaddingTlv::new_zeros(len).to_raw();
        pad.clear_reflector_flags();
        self.push(pad).is_ok()
    }

    /// Propagate RFC 10052 limits to processed BER metadata even if the
    /// padding size did not change (BER-02 §5.3.4).
    pub(crate) fn mark_control_nonconformant(&mut self, reasons: &mut BerConformanceErrors) {
        self.set_reflected_control_c_flag();
        if self.mark_ber_tlvs_nonconformant() {
            reasons.insert(BerConformanceReason::Type12Nonconformant);
        }
    }

    /// Rebuild locally generated padding after Type 12 sizing. Only complete
    /// patterns are usable. The caller decides whether the original request
    /// passed BER validation, independently of any Type 12 C flag.
    /// Returns whether the value fit exactly, or None for unusable metadata.
    pub(crate) fn repair_reflected_padding(&mut self, fallback: &Pattern) -> Option<bool> {
        let mut metadata = self
            .non_hmac_tlvs()
            .iter()
            .enumerate()
            .filter(|(_, t)| t.tlv_type == TlvType::ResidualBer);
        let (ber, raw) = metadata.next()?;
        if metadata.next().is_some() || !raw.is_processable() {
            return None;
        }
        let pattern = processed_ber_pattern(&raw.value)?;
        let padding = self
            .non_hmac_tlvs()
            .iter()
            .position(|t| t.tlv_type == TlvType::ExtraPadding)?;
        let (raw, pad) = ber_and_padding_mut(self.non_hmac_tlvs_mut(), ber, padding);
        if !pad.is_processable() {
            return None;
        }
        let pattern = pattern.map_or_else(|| fallback.bytes(), |r| &raw.value[r]);
        let remainder = pad.value.len() % pattern.len();
        pad.value.truncate(pad.value.len() - remainder);
        fill_with_pattern(&mut pad.value, pattern);
        Some(remainder == 0)
    }

    /// The forward counters describe the request. A successful Type 12
    /// resize, including omitted or empty padding, leaves them usable
    /// (draft-ietf-bpm-stamp-ber-02 §5.3.4).
    pub fn finish_ber_padding(&mut self, original_len: Option<usize>) -> BerConformanceErrors {
        self.finish_ber_padding_with_pattern(original_len, &Pattern::Default)
    }

    pub(crate) fn finish_ber_padding_with_pattern(
        &mut self,
        original_len: Option<usize>,
        fallback: &Pattern,
    ) -> BerConformanceErrors {
        let mut reasons = BerConformanceErrors::default();
        let Some(ber) = self
            .non_hmac_tlvs()
            .iter()
            .position(|t| t.tlv_type == TlvType::ResidualBer)
        else {
            return reasons;
        };
        let raw = &self.non_hmac_tlvs()[ber];
        if !raw.is_processable() || raw.flags.conformant_reflected {
            return reasons;
        }
        let controlled = self
            .non_hmac_tlvs()
            .iter()
            .any(|t| t.tlv_type == TlvType::ReflectedControl && t.is_processable());
        let padding_len = self
            .non_hmac_tlvs()
            .iter()
            .find(|t| t.tlv_type == TlvType::ExtraPadding)
            .map(|t| t.value.len());
        if original_len.is_none() {
            reasons.insert(BerConformanceReason::MissingPadding);
        } else {
            let trimmed =
                padding_len.is_some() && self.repair_reflected_padding(fallback) == Some(false);
            if trimmed || (!controlled && original_len != padding_len) {
                reasons.insert(BerConformanceReason::PaddingResized);
            }
        }
        if !reasons.is_empty() {
            self.non_hmac_tlvs_mut()[ber].set_conformant_reflected();
        }
        reasons
    }

    #[cfg(test)]
    /// Reflect captured headers into Types 246/247 (ext-hdr-26 §§4.1–4.2, 6.1–6.2).
    /// Match by length and nonzero Requested octets (zero is a wildcard), then
    /// copy the tail while preserving nonzero Requested. Consume unique matches.
    /// No capture or match sets C without changing the value.
    /// `captured_fixed` is one IP header; use `process_reflected_headers_multi`
    /// for stacked headers. `captured_ext_headers` holds concatenated IPv6
    /// headers in wire order, with each header's Next Header byte.
    pub fn process_reflected_headers(
        &mut self,
        captured_fixed: Option<&[u8]>,
        captured_ext_headers: Option<&[u8]>,
    ) {
        let fixed_list: Option<Vec<Vec<u8>>> = captured_fixed.map(|b| {
            if b.is_empty() {
                Vec::new()
            } else {
                vec![b.to_vec()]
            }
        });
        self.process_reflected_headers_multi(fixed_list.as_deref(), captured_ext_headers);
    }

    /// Reflect multiple fixed IP headers in outer-to-inner order
    /// (ext-hdr-26 §6.2). None means the backend cannot capture IP headers.
    /// Each Type-247 TLV consumes the first matching unconsumed header:
    /// zero Requested matches by length; nonzero requires a unique wildcard match.
    /// Repeated same-length requests therefore select successive headers.
    pub fn process_reflected_headers_multi(
        &mut self,
        captured_fixed: Option<&[Vec<u8>]>,
        captured_ext_headers: Option<&[u8]>,
    ) {
        self.process_reflected_headers_with_policy(
            captured_fixed,
            captured_ext_headers,
            true,
            true,
        );
    }

    /// Apply the local reflection policy before accessing captured header data
    /// (ext-hdr-26 §§4.2, 6.2, 9). Refusal preserves the request and sets C.
    pub fn process_reflected_headers_with_policy(
        &mut self,
        captured_fixed: Option<&[Vec<u8>]>,
        captured_ext_headers: Option<&[u8]>,
        allow_fixed: bool,
        allow_ext: bool,
    ) {
        self.process_reflected_headers_with_diagnostics(
            captured_fixed,
            captured_ext_headers,
            allow_fixed,
            allow_ext,
        );
    }

    /// Apply the same wire decisions while tracking the provenance of C flags.
    pub(crate) fn process_reflected_headers_with_diagnostics(
        &mut self,
        captured_fixed: Option<&[Vec<u8>]>,
        captured_ext_headers: Option<&[u8]>,
        allow_fixed: bool,
        allow_ext: bool,
    ) -> TlvConformanceErrors {
        Self::apply_reflected_headers(
            self.non_hmac_tlvs_mut(),
            captured_fixed,
            captured_ext_headers,
            allow_fixed,
            allow_ext,
        )
    }

    pub(crate) fn processed_reflected_header_count(&self) -> usize {
        self.non_hmac_tlvs()
            .iter()
            .filter(|tlv| {
                tlv.is_processable()
                    && matches!(
                        tlv.tlv_type,
                        TlvType::ReflectedFixedHdr | TlvType::ReflectedIpv6ExtHdr
                    )
            })
            .count()
    }

    /// Remove Types 246/247 until `base_len + self.wire_size() <= max_reply_bytes`
    /// (ext-hdr-26 §7.2). Remove complete header TLVs from the end;
    /// leave other types unchanged and repair wire indices. Return the count removed.
    /// In-place reflection does not grow these TLVs, but the reply MTU may differ
    /// from the request's. A zero limit disables trimming.
    pub fn trim_reflected_headers_to_size(
        &mut self,
        base_len: usize,
        max_reply_bytes: usize,
    ) -> usize {
        if max_reply_bytes == 0 {
            return 0;
        }
        let is_header = |t: &RawTlv| {
            matches!(
                t.tlv_type,
                TlvType::ReflectedFixedHdr | TlvType::ReflectedIpv6ExtHdr
            )
        };
        let Some(mut excess) = (base_len + self.wire_size()).checked_sub(max_reply_bytes) else {
            return 0;
        };
        // Choose from the end in one pass, then remove in one pass: removing
        // and re-measuring one TLV at a time is quadratic in the TLV count,
        // which a single datagram can make large.
        let mut drop = vec![false; self.non_hmac_tlvs().len()];
        let mut removed = 0usize;
        for (index, tlv) in self.non_hmac_tlvs().iter().enumerate().rev() {
            if excess == 0 {
                break;
            }
            if is_header(tlv) {
                drop[index] = true;
                excess = excess.saturating_sub(tlv.wire_size());
                removed += 1;
            }
        }
        // Any oversize left after every header TLV is gone is out of scope.
        if removed > 0 {
            let mut index = 0;
            self.retain_non_hmac(|_| {
                index += 1;
                !drop[index - 1]
            });
        }
        removed
    }

    fn apply_reflected_headers(
        tlvs: &mut [RawTlv],
        captured_fixed: Option<&[Vec<u8>]>,
        captured_ext_headers: Option<&[u8]>,
        allow_fixed: bool,
        allow_ext: bool,
    ) -> TlvConformanceErrors {
        let mut report = TlvConformanceErrors::default();
        let is_header_tlv = |tlv: &RawTlv| {
            matches!(
                tlv.tlv_type,
                TlvType::ReflectedFixedHdr | TlvType::ReflectedIpv6ExtHdr
            )
        };
        // Most packets carry neither type; skip the record bookkeeping below.
        if !tlvs.iter().any(is_header_tlv) {
            return report;
        }
        // ext-hdr-26 §7.1 requires Type 247 before Type 246.
        // If any 247 follows a 246, set C on all header TLVs and copy no data.
        let mut seen_ext = false;
        let mut out_of_order = false;
        for tlv in tlvs.iter().filter(|tlv| tlv.is_processable()) {
            match tlv.tlv_type {
                TlvType::ReflectedIpv6ExtHdr => seen_ext = true,
                TlvType::ReflectedFixedHdr if seen_ext => {
                    out_of_order = true;
                    break;
                }
                _ => {}
            }
        }
        if out_of_order {
            let mut ordinal = 0;
            for tlv in tlvs.iter_mut().filter(|tlv| tlv.is_processable()) {
                if matches!(
                    tlv.tlv_type,
                    TlvType::ReflectedFixedHdr | TlvType::ReflectedIpv6ExtHdr
                ) {
                    tlv.set_conformant_reflected();
                    report.insert_header(TlvConformanceReason::HeaderOrder, ordinal);
                    ordinal += 1;
                }
            }
            return report;
        }

        // Split the captured ext-header blob into individual records (wire
        // order) once. `None` means the backend cannot observe the IP layer.
        let ext_records: Option<Vec<&[u8]>> = captured_ext_headers.map(parse_ext_header_records);
        // Borrow the captured fixed-header list (outer→inner) as slices.
        let fixed_records: Option<Vec<&[u8]>> =
            captured_fixed.map(|list| list.iter().map(Vec::as_slice).collect());

        // Per-packet consumed sets for Type 246 (ext) and Type 247 (fixed)
        // first-fit-with-consumption pairing (§4.2/§6.2 rule 1 first-fit-by-length
        // reconciled with rule 3 outer-to-inner ordering). Each captured header is
        // reflected by at most one TLV. Pair each owner once; wire indices
        // observe the same filled payload.
        let mut consumed_ext: Vec<bool> = Vec::new();
        let mut consumed_fixed: Vec<bool> = Vec::new();
        let mut ordinal = 0;
        for tlv in tlvs.iter_mut().filter(|tlv| tlv.is_processable()) {
            let reason = match tlv.tlv_type {
                TlvType::ReflectedFixedHdr if !allow_fixed => {
                    log::debug!("Header reflection refused by local policy: fixed header");
                    tlv.set_conformant_reflected();
                    Some(TlvConformanceReason::HeaderFixedPolicy)
                }
                TlvType::ReflectedIpv6ExtHdr if !allow_ext => {
                    log::debug!("Header reflection refused by local policy: IPv6 extension header");
                    tlv.set_conformant_reflected();
                    Some(TlvConformanceReason::HeaderIpv6Policy)
                }
                TlvType::ReflectedFixedHdr => Self::apply_reflected_header::<4>(
                    tlv,
                    fixed_records.as_deref(),
                    &mut consumed_fixed,
                ),
                // An extension header is a whole number of 8-octet units.
                TlvType::ReflectedIpv6ExtHdr if tlv.value.len() < 8 || tlv.value.len() % 8 != 0 => {
                    tlv.set_conformant_reflected();
                    Some(TlvConformanceReason::HeaderIpv6Length)
                }
                TlvType::ReflectedIpv6ExtHdr => Self::apply_reflected_header::<8>(
                    tlv,
                    ext_records.as_deref(),
                    &mut consumed_ext,
                ),
                _ => continue,
            };
            if let Some(reason) = reason {
                report.insert_header(reason, ordinal);
            }
            ordinal += 1;
        }
        report
    }

    /// Match a Type-247 (N=4) or Type-246 (N=8) request to the first unconsumed
    /// capture of the same length (ext-hdr-26 §§4.2, 6.2). Nonzero Requested
    /// requires a unique match of its nonzero octets. Consume only a successful
    /// match; absent or ambiguous matches set C without copying.
    fn apply_reflected_header<const N: usize>(
        tlv: &mut RawTlv,
        records: Option<&[&[u8]]>,
        consumed: &mut Vec<bool>,
    ) -> Option<TlvConformanceReason> {
        let Some(records) = records else {
            // The backend cannot observe these headers.
            log_reflected_hdr_unsupported_once();
            tlv.set_conformant_reflected();
            return Some(TlvConformanceReason::HeaderCaptureUnavailable);
        };
        if consumed.len() < records.len() {
            consumed.resize(records.len(), false);
        }
        let len = tlv.value.len();
        let selector = Self::reflected_hdr_selector::<N>(&tlv.value);
        let mut matches = records.iter().enumerate().filter(|(i, header)| {
            !consumed[*i]
                && header.len() == len
                && header.len() >= N
                && selector.is_none_or(|s| {
                    s.iter()
                        .zip(header.iter())
                        .all(|(&want, &actual)| want == 0 || want == actual)
                })
        });
        let found = matches.next().map(|(i, _)| i);
        // Nonzero selectors must identify exactly one unmatched header. An
        // ambiguous request consumes nothing, so later requests can still match.
        // Keep revision 26's explicit rule 1 even for repeated identical
        // selectors; its preceding all-header example conflicts with that rule.
        // See the conformance matrix's revision-26 interpretation.
        if selector.is_some() && found.is_some() && matches.next().is_some() {
            log::debug!(
                "Header reflection selector is ambiguous; returning C without copying data"
            );
            tlv.set_conformant_reflected();
            return Some(TlvConformanceReason::HeaderSelectorAmbiguous);
        }
        match found {
            Some(i) => {
                consumed[i] = true;
                Self::copy_reflected::<N>(&mut tlv.value, records[i]);
                None
            }
            None => {
                if selector.is_some() && records.iter().any(|header| header.len() == len) {
                    log_reflected_hdr_selector_no_match_once();
                } else {
                    log_reflected_hdr_length_mismatch_once();
                }
                tlv.set_conformant_reflected();
                Some(
                    if records
                        .iter()
                        .enumerate()
                        .any(|(i, header)| !consumed[i] && header.len() == len && header.len() >= N)
                    {
                        TlvConformanceReason::HeaderSelectorNoMatch
                    } else {
                        TlvConformanceReason::HeaderLengthUnavailable
                    },
                )
            }
        }
    }

    /// Preserve a nonzero Requested selector (including zero wildcards); fill
    /// an all-zero Requested field from the selected header. Always copy the
    /// header tail into Received (ext-hdr-26 §§4.2, 6.2).
    fn copy_reflected<const N: usize>(value: &mut [u8], header: &[u8]) {
        debug_assert_eq!(value.len(), header.len());
        if Self::reflected_hdr_selector::<N>(value).is_none() {
            value[..N].copy_from_slice(&header[..N]);
        }
        value[N..].copy_from_slice(&header[N..]);
    }

    /// Return a nonzero N-octet Requested selector. All-zero selectors use
    /// ordered first-fit matching instead.
    fn reflected_hdr_selector<const N: usize>(value: &[u8]) -> Option<[u8; N]> {
        let sel: [u8; N] = value.get(..N)?.try_into().ok()?;
        sel.iter().any(|&b| b != 0).then_some(sel)
    }

    /// Sets C on every IPv6 Extension Header Control sub-TLV in Type 12
    /// (draft-ietf-ippm-stamp-ext-hdr-26 §5.1).
    /// Used for unsupported reply-header attachment and duplicate requests;
    /// the latter require C on every offending copy.
    pub fn set_ipv6_ext_hdr_control_c_flag(&mut self) {
        self.set_ipv6_ext_hdr_control_c_with_diagnostics();
    }

    pub(crate) fn set_ipv6_ext_hdr_control_c_with_diagnostics(&mut self) -> TlvConformanceErrors {
        Self::mark_ipv6_ext_hdr_control_c(self.non_hmac_tlvs_mut())
    }

    fn mark_ipv6_ext_hdr_control_c(tlvs: &mut [RawTlv]) -> TlvConformanceErrors {
        let mut report = TlvConformanceErrors::default();
        for tlv in tlvs {
            if tlv.tlv_type != TlvType::ReflectedControl || !tlv.is_processable() {
                continue;
            }
            let value = &mut tlv.value;
            if value.len() < REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE {
                continue;
            }
            // Sub-TLVs use the standard 4-byte STAMP header and begin after the
            // 8-octet fixed fields.
            let mut offset = REFLECTED_CONTROL_TLV_FIXED_FIELDS_SIZE;
            let mut control_count = 0;
            let mut marked = false;
            while let Some(sub) = TlvSpan::at(value, offset) {
                if sub.tlv_type.to_byte() == REFLECTED_CONTROL_SUBTLV_IPV6_EXT_HDR_CONTROL {
                    control_count += 1;
                    // Sub-TLV flags follow the STAMP TLV flag layout.
                    value[offset] |= if sub.end() == offset + TLV_HEADER_SIZE {
                        marked = true;
                        TlvFlags::C
                    } else {
                        TlvFlags::M
                    };
                }
                offset = sub.end();
            }
            if marked {
                // Count only conditions that actually generated a child C.
                // A nonzero-length child gets M, not a C diagnostic by itself.
                report.insert(TlvConformanceReason::ReplyHeaderUnsupported);
                if control_count > 1 {
                    report.insert(TlvConformanceReason::ReplyHeaderDuplicate);
                }
            }
        }
        report
    }

    fn mark_ber_tlvs_nonconformant(&mut self) -> bool {
        let mut marked = false;
        for tlv in self.non_hmac_tlvs_mut().iter_mut().filter(|t| {
            t.tlv_type == TlvType::ResidualBer && !t.is_unrecognized() && !t.is_integrity_failed()
        }) {
            tlv.set_conformant_reflected();
            marked = true;
        }
        marked
    }

    /// Validates and updates Micro-session ID TLVs in a single slice.
    ///
    /// Returns `false` if a non-zero reflector ID doesn't match `refl_id`.
    fn apply_micro_session_id(tlvs: &mut [RawTlv], refl_id: u16) -> bool {
        for tlv in tlvs.iter_mut().filter(|tlv| tlv.is_processable()) {
            if tlv.tlv_type == TlvType::MicroSessionId {
                let Ok(msid) = MicroSessionIdTlv::from_raw(tlv) else {
                    continue;
                };

                if msid.reflector_micro_session_id != 0
                    && msid.reflector_micro_session_id != refl_id
                {
                    return false;
                }

                let updated = MicroSessionIdTlv::new(msid.sender_micro_session_id, refl_id);
                tlv.value = updated.to_raw().value;
            }
        }
        true
    }
}

/// Outcome of answering a single Location sub-TLV, used by the reflector to
/// decide whether to keep processing sub-TLVs (RFC 8972 §4: a malformed TLV
/// stops all further extension-TLV processing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocationSubOutcome {
    /// A generic request was answered with its specific sub-TLV.
    Answered,
    /// The type is not a generic request the reflector can act on; echoed
    /// with the U flag set.
    Unrecognized,
    /// The Length is invalid for the type, or the sub-TLV runs past the end
    /// of the value; marked with the M flag.
    Malformed,
}

/// Which RFC 8972 §4 flag disposition to stamp on a Location sub-TLV's Flags
/// octet. The reflector re-derives U/M/I from scratch (clearing the sender's
/// U=1), mirroring the outer-TLV `clear_reflector_flags` discipline.
#[derive(Debug, Clone, Copy)]
enum LocationSubFlag {
    /// Understood and answered: U=0, M=0, I=0.
    Answered,
    /// Not understood: U=1 (RFC 8972 §4 unrecognized-TLV rule).
    Unrecognized,
    /// Malformed: M=1 (RFC 8972 §4 malformed-TLV rule).
    Malformed,
}

/// Stamps the RFC 8972 §4 flag disposition onto a Location sub-TLV's Flags
/// octet (index 0 of `sub`). No-op on an empty slice.
fn set_sub_tlv_flag(sub: &mut [u8], flag: LocationSubFlag) {
    if let Some(flags) = sub.first_mut() {
        *flags = match flag {
            LocationSubFlag::Answered => 0x00,
            LocationSubFlag::Unrecognized => TlvFlags::U,
            LocationSubFlag::Malformed => TlvFlags::M,
        };
    }
}

/// Splits a captured IPv6 extension-header blob into individual records in
/// wire order. Each record begins at its own on-wire Next Header octet; the
/// record length is `(HdrExtLen + 1) * 8` octets (RFC 8200). Defensive: stops
/// on any short or inconsistent trailing bytes rather than panicking.
fn parse_ext_header_records(blob: &[u8]) -> Vec<&[u8]> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset + 2 <= blob.len() {
        let rec_len = (blob[offset + 1] as usize + 1) * 8;
        let Some(end) = offset.checked_add(rec_len) else {
            break;
        };
        if end > blob.len() {
            break;
        }
        records.push(&blob[offset..end]);
        offset = end;
    }
    records
}

/// Emits a one-time warning when the reflector receives an extension-header
/// reflection request (TLV 246/247) but the backend cannot observe raw IP
/// headers. Fired from `apply_reflected_header`.
fn log_reflected_hdr_unsupported_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        log::warn!(
            "Reflected Fixed/IPv6 Ext Header TLV (Type 247/246) requested, but \
             this backend cannot see those headers; echoing with the C flag \
             (Conformance) per draft-ietf-ippm-stamp-ext-hdr-26 §4.1/§6.1. \
             The pnet backend sees both; the nix backend sees IPv6 extension \
             headers on Linux only."
        );
    }
}

/// Emits a one-time warning when a Reflected Fixed or IPv6 Extension Header
/// Data TLV (Type 247/246) has a Length that matches no captured header (e.g.
/// 20 bytes requested for an IPv6 packet). Per draft-ietf-ippm-stamp-ext-hdr-26
/// §4.1/§6.1 the reflector sets the C flag in that case rather than reflecting
/// a mismatched header.
fn log_reflected_hdr_length_mismatch_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        log::warn!(
            "Reflected Fixed/IPv6 Ext Header TLV (Type 247/246) length matches no \
             received header (for a fixed header, perhaps the wrong address \
             family); echoing with the C flag (Conformance) per \
             draft-ietf-ippm-stamp-ext-hdr-26 §4.1/§6.1."
        );
    }
}

/// Emits a one-time warning when a Reflected Fixed/IPv6 Ext Header Data TLV
/// (Type 246/247) carries a non-zero Requested field that matches none of the
/// captured header(s). Per draft-ietf-ippm-stamp-ext-hdr-26 §4.1/§6.1 the
/// reflector then returns the TLV with the C flag (Conformance) set.
fn log_reflected_hdr_selector_no_match_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        log::warn!(
            "Reflected Fixed/IPv6 Ext Header TLV (Type 246/247) Requested field matched \
             no captured header; echoing with the C flag (Conformance) per \
             draft-ietf-ippm-stamp-ext-hdr-26 §4.1/§6.1."
        );
    }
}

/// Normalize only the processed prefix. An error stops the outer chain even
/// when M belongs to the child alone. The returned range borrows no bytes.
fn validate_ber_children(
    raw: &mut RawTlv,
    reasons: &mut BerConformanceErrors,
    unknown_child: &mut bool,
) -> Result<Option<std::ops::Range<usize>>, ()> {
    if raw.value.len() < RESIDUAL_BER_FIXED_VALUE_SIZE {
        raw.set_conformant_reflected();
        reasons.insert(BerConformanceReason::ShortBerValue);
        raw.set_malformed();
        return Err(());
    }
    if raw.value.len() > usize::from(u16::MAX) {
        raw.set_malformed();
        return Err(());
    }
    let mut pattern = None;
    let mut offset = RESIDUAL_BER_FIXED_VALUE_SIZE;
    while offset < raw.value.len() {
        let Some(sub) = TlvSpan::at(&raw.value, offset) else {
            if let Some(header) = raw.value[offset..].get(..TLV_HEADER_SIZE) {
                // A truncated child can also declare a sub-minimum length.
                let declared = usize::from(u16::from_be_bytes([header[2], header[3]]));
                if is_ber_pattern(header, 0) && declared < RESIDUAL_BER_MIN_PATTERN_SIZE {
                    reasons.insert(BerConformanceReason::ShortPattern);
                }
                raw.value[offset] = ber_sub_tlv_flags(&raw.value, offset) | TlvFlags::M;
            }
            raw.set_malformed();
            return Err(());
        };
        if is_ber_pattern(&raw.value, offset) {
            if pattern.replace(sub.value()).is_some() {
                reasons.insert(BerConformanceReason::DuplicatePattern);
            }
            if sub.len < RESIDUAL_BER_MIN_PATTERN_SIZE {
                raw.value[offset] = TlvFlags::M;
                reasons.insert(BerConformanceReason::ShortPattern);
                return Err(());
            }
        } else {
            *unknown_child = true;
        }
        raw.value[offset] = ber_sub_tlv_flags(&raw.value, offset);
        offset = sub.end();
    }
    Ok(pattern)
}

/// Whether the sub-TLV at `offset` in a BER value is the pattern sub-TLV.
fn is_ber_pattern(value: &[u8], offset: usize) -> bool {
    value[offset + 1] == RESIDUAL_BER_PATTERN_SUBTLV_TYPE
}

/// Reflector flags for a BER sub-TLV: U for an unknown type (RFC 8972 §4).
fn ber_sub_tlv_flags(value: &[u8], offset: usize) -> u8 {
    if is_ber_pattern(value, offset) {
        0
    } else {
        TlvFlags::U
    }
}

/// The explicit pattern of a BER value that `process_ber` already accepted:
/// `Some(None)` uses the default pattern. Returns `None` when the value is
/// malformed, has a short or duplicate pattern, or a sub-TLV carries M, I or
/// C, so the padding must not be repaired.
fn processed_ber_pattern(value: &[u8]) -> Option<Option<std::ops::Range<usize>>> {
    if value.len() < RESIDUAL_BER_FIXED_VALUE_SIZE {
        return None;
    }
    let mut pattern = None;
    for sub in TlvFrames::new(value, RESIDUAL_BER_FIXED_VALUE_SIZE) {
        let sub = sub.ok()?;
        if sub.flags.malformed || sub.flags.integrity_failed || sub.flags.conformant_reflected {
            return None;
        }
        if is_ber_pattern(value, sub.start) {
            if sub.flags.unrecognized
                || pattern.is_some()
                || sub.len < RESIDUAL_BER_MIN_PATTERN_SIZE
            {
                return None;
            }
            pattern = Some(sub.value());
        }
    }
    Some(pattern)
}

/// Mutable access to the BER TLV and its Extra Padding TLV at once.
fn ber_and_padding_mut(
    tlvs: &mut [RawTlv],
    ber: usize,
    padding: usize,
) -> (&mut RawTlv, &mut RawTlv) {
    assert_ne!(ber, padding, "BER and padding are different TLVs");
    if ber < padding {
        let (head, tail) = tlvs.split_at_mut(padding);
        (&mut head[ber], &mut tail[0])
    } else {
        let (head, tail) = tlvs.split_at_mut(ber);
        (&mut tail[0], &mut head[padding])
    }
}

/// Overwrite aligned padding with whole repetitions of the effective pattern.
fn fill_with_pattern(padding: &mut [u8], pattern: &[u8]) {
    for (byte, expected) in padding.iter_mut().zip(pattern.iter().cycle()) {
        *byte = *expected;
    }
}

#[cfg(test)]
mod tests;
