//! Steps of opening a sender run: key, socket, static TLVs and MTU budget.

use super::*;

/// Load before touching the network. A configured key must be usable in
/// both modes, even when only received TLVs use it.
pub(super) fn send_mode(
    conf: &Configuration,
    updates: Option<&mut tokio::sync::watch::Receiver<HmacKey>>,
) -> Result<SendMode, crate::StartupError> {
    if conf.check_imix.is_some() {
        return Err(crate::StartupError::config(
            "--check-imix is an offline operation",
        ));
    }
    if conf.imix.is_some() {
        conf.validate().map_err(crate::StartupError::config)?;
    }
    let key = match updates {
        Some(rx) => Some(rx.borrow_and_update().clone()),
        None => conf.key_source().load_key()?,
    };
    if key.is_some() {
        log::info!("HMAC authentication enabled");
    }
    if is_auth(conf.auth_mode) {
        let key = key.ok_or_else(|| {
            crate::StartupError::config(
                "Authenticated mode (-A A) requires HMAC key (--hmac-key or --hmac-key-file)",
            )
        })?;
        return Ok(SendMode::Auth { key });
    }
    let sign_tlvs = conf.tlv_hmac != TlvHmacMode::Off;
    if !sign_tlvs && key.is_some() {
        log::info!("--tlv-hmac off: the configured key still verifies reflected TLV HMACs");
    }
    Ok(SendMode::Open { key, sign_tlvs })
}

/// Binds, configures and connects the sender socket. Returns the socket and
/// the ECN codepoint it marks on egress, when marking succeeded.
pub(super) async fn open_socket(
    conf: &Configuration,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> Result<(UdpSocket, Option<u8>), crate::StartupError> {
    let std_socket =
        crate::net_policy::bind_sender(local_addr, remote_addr, &conf.local_reflector_port)
            .map_err(|e| {
                crate::StartupError::io(format!("Cannot bind to address {local_addr}"), e)
            })?;
    tracing::info!(
        local_reflector_inventory = if conf.local_reflector_port.is_empty() {
            "unspecified"
        } else {
            "configured"
        },
        entries = conf.local_reflector_port.len(),
        remote = %remote_addr,
        "sender_port_policy"
    );
    crate::net_policy::set_hops(&std_socket)
        .map_err(|e| crate::StartupError::io("Cannot set TTL/Hop Limit 255", e))?;
    if conf.zero_udp_checksum {
        enable_zero_udp_checksum(&std_socket)
            .map_err(|e| crate::StartupError::io("Cannot enable zero UDP transmit checksum", e))?;
        log::info!("IPv4 zero UDP transmit checksum enabled for authenticated BER");
    }
    // Bind to the device before connecting so the route lookup uses it.
    if let Some(name) = conf.interface.as_deref() {
        crate::net_policy::bind_to_interface(&std_socket, name)
            .map_err(|e| crate::StartupError::io(format!("Cannot bind to interface {name}"), e))?;
    }
    std_socket
        .set_nonblocking(true)
        .map_err(|e| crate::StartupError::io("Cannot make the socket nonblocking", e))?;
    let socket = UdpSocket::from_std(std_socket)
        .map_err(|e| crate::StartupError::io("Cannot register the socket", e))?;

    if conf.imix.is_some()
        || conf.ber
        || conf.ber_fill_mtu
        || !conf.attach_ext_hdr.is_empty()
        || !conf.reflected_fixed_hdr.is_empty()
        || !conf.reflected_ipv6_ext_hdr.is_empty()
    {
        conf.validate().map_err(crate::StartupError::config)?;
        // Set Don't Fragment and let the kernel report the path MTU.
        // Probes are sized to fit that MTU; a fragmented probe would hide
        // the oversize instead of failing at send time.
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let value: nix::libc::c_int = nix::libc::IP_PMTUDISC_DO;
            let (level, option) = if conf.remote_ip().is_ipv6() {
                (nix::libc::IPPROTO_IPV6, nix::libc::IPV6_MTU_DISCOVER)
            } else {
                (nix::libc::IPPROTO_IP, nix::libc::IP_MTU_DISCOVER)
            };
            // SAFETY: `socket` owns the open fd for the whole call, and
            // `value` is a live, aligned c_int whose exact size is passed.
            if unsafe {
                nix::libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    option,
                    std::ptr::addr_of!(value).cast(),
                    std::mem::size_of_val(&value) as _,
                )
            } != 0
            {
                return Err(crate::StartupError::io(
                    "Sender PMTU setup",
                    std::io::Error::last_os_error(),
                ));
            }
        }
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        enable_mtu_discovery(&socket, conf.remote_ip())
            .map_err(|e| crate::StartupError::io("Sender PMTU setup", e))?;
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let configured_egress_ecn = if conf.cos {
        // Linux dual-stack sockets use IPv4 options for mapped destinations.
        // Darwin rejects IPPROTO_IP options on IPv6 sockets.
        #[cfg(target_os = "linux")]
        let is_ipv6 = remote_addr.ip().to_canonical().is_ipv6();
        #[cfg(not(target_os = "linux"))]
        let is_ipv6 = local_addr.is_ipv6();

        let tos = ClassOfServiceTlv::new(conf.dscp, conf.ecn).wire_tos();
        let configured = match set_egress_tos(&socket, is_ipv6, tos) {
            Ok(()) => {
                log::info!(
                    "Egress TOS/Traffic Class set to 0x{tos:02x} (DSCP={}, ECN={})",
                    conf.dscp,
                    conf.ecn
                );
                Some(tos & 3)
            }
            Err(e) => {
                log::warn!("Failed to confirm egress DSCP/ECN marking: {e}");
                None
            }
        };
        // Reverse feedback is useful even if the egress marking failed.
        if let Err(e) = enable_reply_tos_reception(&socket, is_ipv6) {
            log::warn!(
                "Reverse-path ECN observations unavailable: {e}. Reflected CoS EC2 remains usable"
            );
        }
        configured
    } else {
        None
    };
    #[cfg(target_os = "windows")]
    let configured_egress_ecn = {
        if conf.cos && conf.ecn == 3 {
            log::warn!("Winsock cannot originate CE. Probes use system ECN policy");
        }
        // Per-message ECN is confirmed only after the first complete send.
        None
    };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "windows"
    )))]
    let configured_egress_ecn = {
        if conf.cos {
            log::warn!("Egress marking and reverse-path ECN are unavailable. Only reflected CoS EC2 is active");
        }
        None
    };

    // draft-ietf-ippm-stamp-ext-hdr-26 §4.2: attach the real IPv6 extension
    // headers requested via --attach-ext-hdr. IPv6 destinations only, and
    // Linux only: `libc` does not expose the sticky IPV6_HOPOPTS /
    // IPV6_DSTOPTS options on Darwin (see `apply_attach_ext_hdrs`).
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let attach_specs = conf.attach_ext_hdrs();
        if !attach_specs.is_empty() {
            if conf.remote_ip().is_ipv6() {
                apply_attach_ext_hdrs(socket.as_raw_fd(), &attach_specs).map_err(|e| {
                    crate::StartupError::io("Cannot attach requested IPv6 header", e)
                })?;
            } else {
                log::warn!(
                    "--attach-ext-hdr is IPv6-only (IPv6 extension headers do not exist for \
                     IPv4); the {} header(s) are not attached and no Type-13 request TLV is \
                     emitted for an IPv4 destination",
                    attach_specs.len()
                );
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !conf.attach_ext_hdr.is_empty() {
            log::warn!(
                "--attach-ext-hdr (real IPv6 extension header attachment) requires Linux; \
                 the header(s) are not attached on this platform, but the matching Type-13 \
                 request TLV(s) are still sent (draft-ietf-ippm-stamp-ext-hdr-26 §4.2)"
            );
        }
    }

    // Connect after setting sticky IPv6 headers: IPV6_HOPOPTS/IPV6_DSTOPTS
    // invalidate Linux's cached route. Connecting last populates the route
    // used by the pre-send MTU check, without transmitting a probe first.
    if let Err(e) = socket.connect(remote_addr).await {
        return Err(crate::StartupError::io(
            format!("Cannot connect to address {remote_addr}"),
            e,
        ));
    }
    Ok((socket, configured_egress_ecn))
}

/// Enables kernel RX/TX timestamps on the connected socket.
#[cfg(all(feature = "hwtstamp", any(target_os = "linux", target_os = "macos")))]
pub(super) fn kernel_timestamping(
    conf: &Configuration,
    socket: &UdpSocket,
    tx: bool,
) -> crate::hwtstamp::EnabledTimestamping {
    // Kernel timestamping (feature "hwtstamp"): kernel RX timestamps give a
    // precise T4; TX timestamps from the error queue retroactively correct
    // the stored T1 used for forward one-way delay. `auto` uses the kernel
    // software tier; `on` additionally attempts NIC hardware (Linux).
    {
        use std::os::fd::AsRawFd;

        use crate::hwtstamp::{self, HwTsMode};
        if conf.hwtstamp == HwTsMode::Off {
            hwtstamp::EnabledTimestamping::default()
        } else {
            #[cfg(target_os = "linux")]
            let want_hw = conf.hwtstamp == HwTsMode::On && {
                let iface = conf
                    .interface
                    .clone()
                    .or_else(|| hwtstamp::interface_for_addr(conf.local_addr));
                let cap = hwtstamp::probe(iface.as_deref());
                cap.any_hw_supported()
                    && iface
                        .as_deref()
                        .map(hwtstamp::request_nic_hw_timestamping)
                        .unwrap_or(false)
            };
            #[cfg(not(target_os = "linux"))]
            let want_hw = false;
            let enabled =
                hwtstamp::enable_socket_timestamping(socket.as_raw_fd(), true, tx, want_hw);
            log::info!(
                "sender kernel timestamping: rx_kernel={} rx_hw={} tx_kernel={} tx_hw={}",
                enabled.rx_kernel,
                enabled.rx_hw,
                enabled.tx_kernel,
                enabled.tx_hw
            );
            enabled
        }
    }
}

/// The AIMD controller for `--cos` with an ECT codepoint, if active.
pub(super) fn congestion_controller(
    conf: &Configuration,
    ecn_response_active: bool,
    dynamic_control: bool,
) -> Option<CongestionState> {
    ecn_response_active.then(|| {
        let params = AimdParams {
            base_interval: conf.send_delay.duration(),
            backoff_factor: conf.ecn_backoff_factor,
            max_interval: Duration::from_millis(conf.ecn_max_delay as u64),
            recovery_step: Duration::from_millis(conf.ecn_recovery_step as u64),
        };
        log::info!(
            "AIMD congestion-response controller enabled (draft-ietf-bpm-stamp-cos-ecn-00 \
             §3.4): base={:?} backoff_factor={} max={}ms recovery_step={}ms{}",
            conf.send_delay.duration(),
            conf.ecn_backoff_factor,
            conf.ecn_max_delay,
            conf.ecn_recovery_step,
            if dynamic_control {
                " (also scaling --reflected-control-interval-ns per §3.4-3)"
            } else {
                ""
            }
        );
        if conf.ecn == 2 {
            CongestionState::classic(params, Duration::from_secs(u64::from(conf.timeout)))
        } else {
            CongestionState::new(params)
        }
    })
}

/// Access Report retransmission state, when `--access-report` is set.
pub(super) fn access_report_state(conf: &Configuration) -> Option<AccessReportRetransmitState> {
    // Access Reports are event-driven (RFC 8972 §4.6).
    // Attach only when due and arm only after a successful send; omit the
    // report from static TLVs.
    conf.access_report.map(|access_id| {
        log::info!(
            "Access Report TLV enabled (id={}, code={}); retransmission timer={}s, \
             max_retries={} (RFC 8972 §4.6)",
            access_id,
            conf.access_return_code,
            conf.access_report_timeout,
            conf.access_report_retries
        );
        AccessReportRetransmitState::new(
            Duration::from_secs(conf.access_report_timeout as u64),
            conf.access_report_retries,
            AccessReportTlv::new(access_id, conf.access_return_code),
        )
    })
}

/// The TLVs every probe carries, before route-MTU fitting, and the BER
/// pattern including whether a Bit Pattern sub-TLV is sent.
pub(super) fn static_tlvs(
    conf: &Configuration,
    dynamic_control: bool,
) -> Result<(Vec<RawTlv>, crate::ber::Pattern), crate::StartupError> {
    // Build all extra TLVs (once, before loop)
    let mut extra_tlvs: Vec<RawTlv> = Vec::new();

    if conf.cos {
        // The socket marking remains independent of the RFC's reserved bits.
        let ec1 = match conf.cos_profile {
            crate::cos_policy::CosProfile::Draft => conf.ecn,
            crate::cos_policy::CosProfile::Rfc8972 => 0,
        };
        extra_tlvs.push(ClassOfServiceTlv::new(conf.dscp, ec1).to_raw());
        log::info!(
            "Class of Service TLV enabled ({:?}, DSCP={}, probe ECN={})",
            conf.cos_profile,
            conf.dscp,
            conf.ecn
        );
    }

    if conf.timestamp_info {
        // RFC 8972 §4.3: the Session-Sender MUST send the Timestamp Info TLV
        // value fully zeroed. All four octets describe the reflector's
        // ingress/egress clocks, so there is no sender field to fill. The
        // reflector fills them in on reflection.
        extra_tlvs.push(TimestampInfoTlv::request().to_raw());
        log::info!("Timestamp Information TLV enabled");
    }

    if conf.location {
        // RFC 8972 §4.2: send a compliant request carrying generic Source IP
        // and Destination IP sub-TLVs (zero-filled, correct Lengths, 4-octet
        // headers); the reflector answers with the specific IPv4/IPv6 variants
        // and fills in the observed ports so the sender can detect a NAT.
        extra_tlvs.push(LocationTlv::request().to_raw());
        log::info!("Location TLV enabled");
    }

    if conf.follow_up_telemetry {
        extra_tlvs.push(FollowUpTelemetryTlv::new().to_raw());
        log::info!("Follow-Up Telemetry TLV enabled");
    }

    // Build Destination Node Address TLV (RFC 9503 §3)
    if let Some(addr) = conf.dest_node_addr {
        extra_tlvs.push(DestinationNodeAddressTlv::new(addr).to_raw());
        log::info!("Destination Node Address TLV enabled ({})", addr);
    }

    // Build Return Path TLV (RFC 9503 §4); at most one is sent.
    if let Some(cc) = conf.return_path_cc {
        extra_tlvs.push(ReturnPathTlv::with_control_code(cc).to_raw());
        log::info!("Return Path TLV enabled (control code={})", cc);
    } else if let Some(ref labels) = conf.return_sr_mpls_labels {
        let mut rp = ReturnPathTlv::with_sr_mpls_labels(labels);
        if let Some(addr) = conf.return_address {
            rp.add_return_address(addr);
        }
        extra_tlvs.push(rp.to_raw());
        log::info!("Return Path TLV enabled (SR-MPLS, {} labels)", labels.len());
    } else if let Some(ref sids) = conf.return_srv6_sids {
        let mut rp = ReturnPathTlv::with_srv6_sids(sids);
        if let Some(addr) = conf.return_address {
            rp.add_return_address(addr);
        }
        extra_tlvs.push(rp.to_raw());
        log::info!("Return Path TLV enabled (SRv6, {} SIDs)", sids.len());
    } else if let Some(addr) = conf.return_address {
        extra_tlvs.push(ReturnPathTlv::with_return_address(addr).to_raw());
        log::info!("Return Path TLV enabled (return address={})", addr);
    }

    // Build Micro-session ID TLV (RFC 9534 §3.1)
    if let Some(sender_id) = conf.micro_session_id {
        extra_tlvs.push(micro_session_request_tlv(
            sender_id,
            conf.reflector_member_link_id,
        ));
        log::info!(
            "Micro-session ID TLV enabled (sender_id={}, reflector_id={:?})",
            sender_id,
            conf.reflector_member_link_id
        );
    }

    // Burst requests use a reusable, per-target Type 12 template. A
    // zero-count or extension-only request stays in the static chain.
    if dynamic_control {
        log::info!(
            "Type 12 starts at one unpadded reply (maximum count={}, length={}, interval={}ns)",
            conf.reflected_control_count,
            conf.reflected_control_length,
            conf.reflected_control_interval_ns
        );
    } else if let Some(control) = build_reflected_control_tlv(
        conf.reflected_control_length,
        conf.reflected_control_count,
        conf.reflected_control_interval_ns,
        conf.reflected_control_no_ext_hdr,
    ) {
        extra_tlvs.push(control.to_raw());
    }

    // Standalone Extra Padding TLV (RFC 8972 §4.1), independent of BER.
    // Pseudorandom fill, as §4.1 recommends. `validate()` has already
    // rejected combining this with --ber, which needs a known pattern.
    if let Some(bytes) = conf.extra_padding {
        extra_tlvs.push(ExtraPaddingTlv::new(bytes).to_raw());
        log::info!("Extra Padding TLV enabled ({bytes} value octets)");
    }

    // Send one combined BER TLV and known-pattern Extra Padding.
    let ber_pattern = conf
        .sender_ber_pattern()
        .map_err(crate::StartupError::config)?;
    if conf.ber {
        let pattern = ber_pattern.bytes();
        // Keep only one repetition in the automatic template. Materialize
        // the full value once the actual IP and UDP budgets are known.
        let repetitions = if conf.ber_fill_mtu {
            1
        } else {
            conf.ber_padding_size / pattern.len()
        };
        extra_tlvs.push(RawTlv::new(
            TlvType::ExtraPadding,
            pattern.repeat(repetitions),
        ));
        // Only explicit patterns travel on the wire (§5.3.1).
        let value = ResidualBerValue::request(RESIDUAL_BER_PATTERN_SUBTLV_TYPE, ber_pattern.wire())
            .and_then(|v| v.to_raw())
            .map_err(|e| crate::StartupError::config(format!("Invalid BER value: {e}")))?;
        extra_tlvs.push(value);
        log::info!(
            "Residual BER enabled (Type {}, padding={}, pattern={})",
            crate::tlv::RESIDUAL_BER_TLV_TYPE,
            if conf.ber_fill_mtu {
                "route MTU".to_owned()
            } else {
                conf.ber_padding_size.to_string()
            },
            hex::encode(pattern)
        );
    }

    // Reflected Fixed / IPv6 Extension Header Data TLVs
    // (draft-ietf-ippm-stamp-ext-hdr-26 §4.2, §6.2). The value is a
    // Requested field (4 octets for Type 14, 8 for Type 13), zero or a
    // selector, followed by a zeroed Reflected field. The reflector fills
    // the Reflected field when it can see the header, or returns the TLV
    // with the C flag set (§4.1, §6.1).
    extra_tlvs.extend(reflected_header_request_tlvs(conf));
    Ok((extra_tlvs, ber_pattern))
}

/// Invariant parts of a probe. The route MTU is deliberately not cached.
#[derive(Clone, Copy)]
pub(super) struct ProbeSize {
    pub(super) layout: crate::sizing::UdpLayout,
    /// STAMP base, generated HMAC and worst-case per-probe fields (UDP payload bytes).
    fixed: usize,
    /// Included in `fixed`, reclaimed on automatic probes without a report.
    report_bytes: usize,
    fill_mtu: bool,
}

pub(super) fn probe_size(
    conf: &Configuration,
    use_auth: bool,
    hmac_tlv_sent: bool,
    access_report: bool,
    dynamic_control: bool,
) -> Result<ProbeSize, crate::StartupError> {
    let overflow = || crate::StartupError::config("Probe headers exceed the UDP payload limit");
    let (ipv6, options) = ip_headers(conf)?;
    let layout = crate::sizing::UdpLayout::new(ipv6, options).ok_or_else(overflow)?;
    let base = if use_auth {
        AUTH_BASE_SIZE
    } else {
        UNAUTH_BASE_SIZE
    };
    // The HMAC reserve follows the origination decision, not key possession:
    // with --tlv-hmac off no HMAC TLV is sent, and reserving for one would
    // trim Type 13/14 requests that actually fit on the wire.
    let (dynamic, report_bytes) = dynamic_tlv_bytes(conf, access_report, dynamic_control);
    let fixed = crate::sizing::stamp_len(base, dynamic, hmac_tlv_sent).ok_or_else(overflow)?;
    Ok(ProbeSize {
        layout,
        fixed,
        report_bytes,
        fill_mtu: conf.ber_fill_mtu,
    })
}

pub(super) fn ip_headers(conf: &Configuration) -> Result<(bool, usize), crate::StartupError> {
    let ipv6 = conf.remote_ip().to_canonical().is_ipv6();
    let options = if ipv6 {
        conf.attach_ext_hdrs()
            .iter()
            .try_fold(0usize, |n, h| n.checked_add(h.bytes.len()))
            .ok_or_else(|| {
                crate::StartupError::config("Probe headers exceed the UDP payload limit")
            })?
    } else {
        0
    };
    Ok((ipv6, options))
}

/// Total bytes added during probe construction and the subset reclaimed
/// when the Access Report is absent.
pub(super) fn dynamic_tlv_bytes(
    conf: &Configuration,
    access_report: bool,
    dynamic_control: bool,
) -> (usize, usize) {
    let tlv = |sent: bool, value: usize| if sent { TLV_HEADER_SIZE + value } else { 0 };
    // Both the placeholder and the extension control child occupy four bytes.
    let control = tlv(
        dynamic_control,
        crate::tlv::REFLECTED_CONTROL_TLV_MIN_VALUE_SIZE,
    );
    let malformed = conf
        .malformed
        .map_or(0, |mode| malformed_tlv_bytes(mode).len());
    let report_bytes = tlv(access_report, ACCESS_REPORT_TLV_VALUE_SIZE);
    let dynamic = tlv(conf.direct_measurement, DIRECT_MEASUREMENT_TLV_VALUE_SIZE)
        + report_bytes
        + control
        + malformed;
    (dynamic, report_bytes)
}

impl ProbeSize {
    /// Reserve at least one full pattern before choosing optional headers.
    /// Then use the remaining space for as many repetitions as possible.
    pub(super) fn fit(
        self,
        tlvs: &mut Vec<RawTlv>,
        mtu: usize,
        ber: Option<&crate::ber::Pattern>,
        attach_access_report: bool,
    ) -> Result<usize, crate::StartupError> {
        let cap = self.layout.payload_cap(mtu);
        let fixed = if self.fill_mtu && !attach_access_report {
            self.fixed - self.report_bytes
        } else {
            self.fixed
        };
        let flexible = ber
            .and_then(|pattern| {
                let pad = tlvs.iter().find(|t| t.tlv_type == TlvType::ExtraPadding)?;
                pad.value.len().checked_sub(pattern.bytes().len())
            })
            .unwrap_or(0);
        let removed = enforce_egress_mtu(tlvs, cap, fixed, flexible);
        if let Some(pattern) = ber {
            if self.fill_mtu {
                fill_ber_padding(tlvs, cap, fixed, pattern.bytes())?;
            } else {
                crate::ber::fit_padding(tlvs, cap, fixed, pattern)
                    .map_err(|e| crate::StartupError::io("Cannot fit the BER padding", e))?;
            }
        }
        Ok(removed)
    }
}

/// Only the sender builds this template. Its validated pattern is already
/// known, so sizing does not need to decode the BER metadata again.
fn fill_ber_padding(
    tlvs: &mut [RawTlv],
    cap: usize,
    fixed: usize,
    pattern: &[u8],
) -> Result<(), crate::StartupError> {
    let total = crate::sizing::tlv_bytes(tlvs)
        .and_then(|len| fixed.checked_add(len))
        .ok_or_else(|| crate::StartupError::config("BER probe length overflow"))?;
    let padding = tlvs
        .iter_mut()
        .find(|t| t.tlv_type == TlvType::ExtraPadding)
        .ok_or_else(|| crate::StartupError::config("Missing BER padding TLV"))?;
    let mandatory = total - padding.value.len();
    let len = crate::sizing::whole_patterns(cap.saturating_sub(mandatory), pattern.len())
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            crate::StartupError::config(format!(
                "Cannot fit the BER padding: UDP payload limit {cap} bytes, \
                 mandatory fields {mandatory} bytes, pattern {} bytes",
                pattern.len()
            ))
        })?;
    if len != padding.value.len() {
        padding.value = pattern.repeat(len / pattern.len());
    }
    Ok(())
}

fn startup_mtu(
    route: Option<u32>,
    header_requests: bool,
    fill_mtu: bool,
    ipv6: bool,
) -> Result<usize, crate::StartupError> {
    match route {
        Some(mtu) => Ok(mtu as usize),
        None if fill_mtu => Err(crate::StartupError::config(
            "--ber-fill-mtu requires a known egress route MTU",
        )),
        None if header_requests => Err(crate::StartupError::config(
            "Header reflection requires a known egress route MTU",
        )),
        None => Ok(if ipv6 { 1280 } else { 1500 }),
    }
}

/// Keep the startup budget with the TLVs fitted to it. This lets the
/// sender validate the actual packet without a second lookup or refit.
pub(super) struct InitialFit {
    pub(super) template: Option<Vec<RawTlv>>,
    pub(super) header_trimmed: usize,
    pub(super) tracked_mtu: Option<u32>,
}

/// Header requests and automatic BER require a known route MTU. Fixed
/// BER retains the family fallback when no kernel estimate is available.
pub(super) fn fit_to_route(
    conf: &Configuration,
    socket: &UdpSocket,
    extra_tlvs: &mut Vec<RawTlv>,
    size: ProbeSize,
    header_requests: bool,
    pattern: &crate::ber::Pattern,
) -> Result<InitialFit, crate::StartupError> {
    let route_mtu = egress_mtu(socket);
    // IMIX budgets every requested TLV against each exact wire size.
    // Never trim a header to make an otherwise invalid mix appear feasible.
    if conf.imix.is_some() {
        return Ok(InitialFit {
            template: None,
            header_trimmed: 0,
            tracked_mtu: route_mtu,
        });
    }
    let mtu = startup_mtu(
        route_mtu,
        header_requests,
        conf.ber_fill_mtu,
        conf.remote_ip().to_canonical().is_ipv6(),
    )?;
    let tracked_mtu = route_mtu.filter(|_| header_requests || conf.ber);
    let template = tracked_mtu.map(|_| extra_tlvs.clone());
    let header_trimmed = size.fit(extra_tlvs, mtu, conf.ber.then_some(pattern), true)?;
    log_header_trim(header_trimmed, mtu);
    Ok(InitialFit {
        template,
        header_trimmed,
        tracked_mtu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ber::Pattern,
        sizing::UdpLayout,
        tlv::{ExtraPaddingTlv, ResidualBerValue, RESIDUAL_BER_PATTERN_SUBTLV_TYPE},
    };

    #[test]
    fn unknown_mtu_rejects_header_requests_and_automatic_ber() {
        for ipv6 in [false, true] {
            assert!(startup_mtu(None, true, false, ipv6).is_err());
            assert!(startup_mtu(None, false, true, ipv6).is_err());
            assert_eq!(
                startup_mtu(None, false, false, ipv6).unwrap(),
                if ipv6 { 1280 } else { 1500 }
            );
            assert_eq!(startup_mtu(Some(1170), true, true, ipv6).unwrap(), 1170);
        }
    }

    #[test]
    fn ber_fill_mtu_obeys_udp_limits_and_never_splits_a_pattern() {
        for (ipv6, options, max_payload) in [(false, 0, 65_507), (true, 16, 65_511)] {
            let size = ProbeSize {
                layout: UdpLayout::new(ipv6, options).unwrap(),
                fixed: 112 + 20,
                report_bytes: 0,
                fill_mtu: true,
            };
            for pattern in [Pattern::Default, Pattern::Explicit([1, 2, 3, 4, 5].into())] {
                let bytes = pattern.bytes();
                let mut probe = vec![
                    ResidualBerValue::request(RESIDUAL_BER_PATTERN_SUBTLV_TYPE, pattern.wire())
                        .unwrap()
                        .to_raw()
                        .unwrap(),
                    RawTlv::new(TlvType::ExtraPadding, bytes.to_vec()),
                ];
                let mandatory = 112 + 20 + probe[0].wire_size() + 4;
                let headers = if ipv6 { 48 + options } else { 28 };
                let minimum = headers + mandatory + bytes.len();
                for mtu in [minimum, minimum + 1, 1500, usize::MAX, minimum] {
                    assert_eq!(size.fit(&mut probe, mtu, Some(&pattern), false).unwrap(), 0);
                    let available = (mtu - headers).min(max_payload) - mandatory;
                    assert_eq!(probe[1].value, bytes.repeat(available / bytes.len()));
                }
                assert!(size
                    .fit(&mut probe, minimum - 1, Some(&pattern), false)
                    .is_err());
                assert!(fill_ber_padding(&mut probe, usize::MAX, usize::MAX, bytes).is_err());
            }
        }
    }

    #[test]
    fn one_ber_pattern_takes_priority_over_optional_headers() {
        let bytes = [1, 2, 3, 4, 5];
        let pattern = Pattern::Explicit(bytes.into());
        let template = vec![
            ResidualBerValue::request(RESIDUAL_BER_PATTERN_SUBTLV_TYPE, pattern.wire())
                .unwrap()
                .to_raw()
                .unwrap(),
            ExtraPaddingTlv {
                padding: bytes.repeat(10),
            }
            .to_raw(),
            RawTlv::new(TlvType::ReflectedFixedHdr, vec![0; 20]),
        ];
        let size = ProbeSize {
            layout: UdpLayout::new(true, 16).unwrap(),
            report_bytes: 0,
            fill_mtu: false,
            fixed: crate::sizing::stamp_len(AUTH_BASE_SIZE, 0, true).unwrap(),
        };
        let minimum = 40 + 16 + 8 + 112 + 20 + template[0].wire_size() + 4 + bytes.len();
        for (extra, removed, repetitions) in [(0, 1, 1), (23, 1, 5), (24, 0, 1), (69, 0, 10)] {
            let mut probe = template.clone();
            assert_eq!(
                size.fit(&mut probe, minimum + extra, Some(&pattern), false)
                    .unwrap(),
                removed
            );
            assert_eq!(probe.len(), template.len() - removed);
            assert_eq!(probe[0], template[0]);
            assert_eq!(probe[1].value, bytes.repeat(repetitions));
        }
        let mut probe = template;
        assert!(size
            .fit(&mut probe, minimum - 1, Some(&pattern), false)
            .is_err());
    }
}
