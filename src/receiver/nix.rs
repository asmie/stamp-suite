//! Receiver implementation using nix crate for real TTL capture via IP_RECVTTL.
//!
//! Preferred on Linux systems. No special privileges required for regular UDP sockets.

#[cfg(target_os = "linux")]
mod deadline;

use std::{
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};

use nix::{
    libc,
    sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrStorage},
};
use tokio::net::UdpSocket;

use crate::configuration::Configuration;

use super::{
    cleanup::SessionCleanup,
    ingest::{ReceivedPacket, ReflectorCore, ReflectorSettings},
    print_reflector_stats,
    transmit::{DatagramSender, ReplyQueue, ShutdownDrain},
    ReceiverSharedState,
};

#[cfg(all(feature = "hwtstamp", target_os = "linux"))]
struct TxCorrelation {
    session: std::sync::Weak<crate::session::Session>,
    sequence: u32,
    trace: bool,
}

/// Datagrams handled per readiness wakeup.
const RECV_BATCH: usize = 32;

/// Requested socket receive buffer.
const RECV_BUFFER_BYTES: usize = 4 << 20;

/// Runs the STAMP Session Reflector using nix for real TTL capture.
///
/// Uses IP_RECVTTL/IPV6_RECVHOPLIMIT socket options to capture the actual
/// TTL/Hop Limit from incoming packets. Preferred on Linux systems.
pub async fn run_receiver(
    conf: &Configuration,
    shared: &ReceiverSharedState,
) -> Result<(), crate::StartupError> {
    let local_addr: SocketAddr = conf.local_socket_addr();
    let std_socket = match std::net::UdpSocket::bind(local_addr) {
        Ok(s) => s,
        Err(e) => {
            return Err(crate::StartupError::io(
                format!("Cannot bind to address {local_addr}"),
                e,
            ));
        }
    };

    run_receiver_with_socket(conf, shared, std_socket).await
}

/// Runs the nix reflector with an already bound, unconnected UDP socket.
///
/// Ownership transfers to the receiver without releasing its port. The bound
/// endpoint must match the configuration (port zero accepts the assigned port).
/// Socket options and nonblocking mode match the nix backend of
/// [`run_receiver`](crate::receiver::run_receiver).
pub async fn run_receiver_with_socket(
    conf: &Configuration,
    shared: &ReceiverSharedState,
    std_socket: std::net::UdpSocket,
) -> Result<(), crate::StartupError> {
    if conf.reflector_backend == Some(crate::configuration::ReflectorBackend::Pnet) {
        return Err(crate::StartupError::config(
            "a pre-bound UDP socket requires the nix reflector backend",
        ));
    }
    let bound = std_socket
        .local_addr()
        .map_err(|e| crate::StartupError::io("Cannot get bound address", e))?;
    let mut expected = conf.local_socket_addr();
    if expected.port() == 0 {
        expected.set_port(bound.port());
    }
    if bound != expected || std_socket.peer_addr().is_ok() {
        return Err(crate::StartupError::config(
            "reflector socket must be unconnected and match the configured bind endpoint",
        ));
    }
    let is_ipv6 = bound.is_ipv6();
    #[cfg(target_os = "linux")]
    let mut lag = conf
        .lag_members
        .as_deref()
        .map(|path| crate::lag::reflector::Reflector::load(conf, path))
        .transpose()?;
    #[cfg(not(target_os = "linux"))]
    if conf.lag_members.is_some() {
        return Err(crate::StartupError::config("--lag-members requires Linux"));
    }
    let interface = conf.interface.as_deref();
    #[cfg(target_os = "linux")]
    let interface = interface.or_else(|| lag.as_ref().map(|l| l.bond()));
    shared
        .listen_port
        .store(bound.port(), std::sync::atomic::Ordering::Relaxed);

    crate::net_policy::set_hops(&std_socket)
        .map_err(|e| crate::StartupError::io("Cannot set reply TTL/Hop Limit 255", e))?;
    // Route-MTU lookups for replies must use the interface or VRF the socket
    // is bound to, not the default routing table.
    let mut bound_oif = 0;
    if let Some(name) = interface {
        crate::net_policy::bind_to_interface(&std_socket, name)
            .map_err(|e| crate::StartupError::io(format!("Cannot bind to interface {name}"), e))?;
        bound_oif = ::nix::net::if_::if_nametoindex(name).map_err(|e| {
            crate::StartupError::io(format!("Cannot find interface {name}"), e.into())
        })?;
    }

    let local_addr = bound;

    // The default buffer holds about a millisecond of traffic at high packet
    // rates, so a short scheduling delay drops requests. The kernel caps the
    // request at net.core.rmem_max.
    if let Err(e) = socket2::SockRef::from(&std_socket).set_recv_buffer_size(RECV_BUFFER_BYTES) {
        log::debug!("Cannot enlarge the receive buffer: {e}");
    }

    // Enable TTL/Hop Limit and TOS/Traffic Class reception with libc directly:
    // nix exposes these options only on Linux, Android and FreeBSD, and this
    // backend also builds for macOS.
    let fd = std_socket.as_raw_fd();
    let enable: libc::c_int = 1;

    // Enable TTL/Hop Limit reception
    let result = if is_ipv6 {
        // SAFETY: `fd` is the open socket owned by `std_socket`; the value
        // pointer and length describe the live `enable` c_int.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVHOPLIMIT,
                &enable as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    } else {
        // SAFETY: `fd` is the open socket owned by `std_socket`; the value
        // pointer and length describe the live `enable` c_int.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_RECVTTL,
                &enable as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    };

    if result < 0 {
        return Err(crate::StartupError::io(
            "Failed to set IP_RECVTTL/IPV6_RECVHOPLIMIT",
            std::io::Error::last_os_error(),
        ));
    }

    // Enable TOS/Traffic Class reception (for DSCP/ECN measurement)
    let tos_result = if is_ipv6 {
        // SAFETY: `fd` is the open socket owned by `std_socket`; the value
        // pointer and length describe the live `enable` c_int.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVTCLASS,
                &enable as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    } else {
        // SAFETY: `fd` is the open socket owned by `std_socket`; the value
        // pointer and length describe the live `enable` c_int.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_RECVTOS,
                &enable as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    };

    if tos_result < 0 {
        // TOS reception is optional (for DSCP/ECN measurement), just log warning
        log::warn!(
            "Failed to set IP_RECVTOS/IPV6_RECVTCLASS: {} (DSCP/ECN measurement disabled)",
            std::io::Error::last_os_error()
        );
    }

    // A dual-stack IPv6 socket also receives IPv4 datagrams as IPv4-mapped
    // addresses. Linux attaches their TTL and TOS only for the IPv4 options,
    // and without a TTL every IPv4 request would be skipped. Darwin rejects
    // IPv4 options here and reports mapped traffic through the IPv6 ones.
    #[cfg(not(target_os = "macos"))]
    if is_ipv6
        && !socket2::SockRef::from(&std_socket)
            .only_v6()
            .unwrap_or(true)
    {
        for (option, name, required) in [
            (libc::IP_RECVTTL, "IP_RECVTTL", true),
            (libc::IP_RECVTOS, "IP_RECVTOS", false),
        ] {
            // SAFETY: `fd` is the open socket owned by `std_socket`; the value
            // pointer and length describe the live `enable` c_int.
            let result = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    option,
                    &enable as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if result < 0 && required {
                return Err(crate::StartupError::io(
                    format!("Failed to set {name} for IPv4 on a dual-stack socket"),
                    std::io::Error::last_os_error(),
                ));
            } else if result < 0 {
                log::warn!(
                    "Failed to set {name} for IPv4 on a dual-stack socket: {} \
                     (IPv4 DSCP/ECN measurement disabled)",
                    std::io::Error::last_os_error()
                );
            }
        }
    }

    // IPv6 extension headers arrive as ancillary data, in wire order, for
    // Type 13 reflection (draft-ietf-ippm-stamp-ext-hdr-26 §4.2). Without
    // them those requests get the C flag.
    #[cfg(target_os = "linux")]
    let ipv6_options = is_ipv6
        && enable_ipv6_options(|option| {
            // SAFETY: fd is open and enable is live for the duration of the call.
            let result = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    option,
                    &enable as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if result < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    #[cfg(not(target_os = "linux"))]
    let ipv6_options = false;

    // Enable packet info reception for destination address (for Location TLV).
    // Without this, a wildcard bind (0.0.0.0/::) reports the bind address as dst_addr.
    #[cfg(target_os = "freebsd")]
    let ipv4_dst_option = libc::IP_RECVDSTADDR;
    #[cfg(not(target_os = "freebsd"))]
    let ipv4_dst_option = libc::IP_PKTINFO;
    let (level, option) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        (libc::IPPROTO_IP, ipv4_dst_option)
    };
    // SAFETY: fd belongs to std_socket and enable is a live c_int.
    let pktinfo_result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &enable as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enable) as libc::socklen_t,
        )
    };
    #[cfg(target_os = "linux")]
    if lag.is_some() {
        if pktinfo_result < 0 {
            return Err(crate::StartupError::io(
                "Cannot enable LAG packet info",
                std::io::Error::last_os_error(),
            ));
        }
        crate::lag::enable_receive_marks(&std_socket)
            .map_err(|e| crate::StartupError::io("Cannot enable SO_RCVMARK for LAG requests", e))?;
    }
    if pktinfo_result < 0 {
        log::warn!(
            "Failed to enable destination address reception: {} (Location TLV may use bind address)",
            std::io::Error::last_os_error()
        );
    }

    // Kernel timestamping (feature "hwtstamp"): enable SO_TIMESTAMPING per
    // the --hwtstamp mode. `auto` requests the kernel-software tier only
    // (no NIC reconfiguration, no privileges needed); `on` additionally
    // attempts NIC hardware filters (SIOCSHWTSTAMP, needs CAP_NET_ADMIN)
    // and falls back to the software tier when that fails.
    #[cfg(feature = "hwtstamp")]
    let kernel_ts = {
        use crate::hwtstamp::{self, HwTsMode};
        if conf.hwtstamp == HwTsMode::Off {
            hwtstamp::EnabledTimestamping::default()
        } else {
            #[cfg(target_os = "linux")]
            let want_hw = conf.hwtstamp == HwTsMode::On && {
                let iface = interface
                    .map(str::to_owned)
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
            let enabled = hwtstamp::enable_socket_timestamping(fd, true, true, want_hw);
            log::info!(
                "kernel timestamping: rx_kernel={} rx_hw={} tx_kernel={} tx_hw={}",
                enabled.rx_kernel,
                enabled.rx_hw,
                enabled.tx_kernel,
                enabled.tx_hw
            );
            enabled
        }
    };
    // Set non-blocking for tokio
    if let Err(e) = std_socket.set_nonblocking(true) {
        return Err(crate::StartupError::io(
            "Failed to set socket non-blocking",
            e,
        ));
    }

    // Wrap in Tokio for async readiness notifications. This loop owns the
    // socket and every burst send; DatagramSender borrows its descriptor,
    // so no shared socket allocation or per-burst socket clone is needed.
    let tokio_socket = match UdpSocket::from_std(std_socket) {
        Ok(s) => s,
        Err(e) => {
            return Err(crate::StartupError::io("Failed to create tokio socket", e));
        }
    };

    let settings = ReflectorSettings::from_config(
        conf,
        shared,
        conf.srv6_return_forwarding && crate::srv6::srh_supported(),
    )?;
    let core = ReflectorCore::new(settings, shared, conf.reflector_queue_capacity as usize);
    let counters = Arc::clone(&core.counters);
    let session_manager = Arc::clone(&core.session_manager);
    let start_time = shared.start_time;
    let output_format = conf.output_format;

    let capture = super::HeaderCapture {
        raw_tunnel_depth: None,
        ipv6_options,
    };
    capture.report(conf, local_addr);
    let mut header_buffer = (ipv6_options && super::HeaderCapture::extension_policy(conf))
        .then(super::CapturedHeaders::default);

    log::info!(
        "STAMP Reflector listening on {} (nix mode, real TTL)",
        local_addr
    );

    // Full-size UDP payloads, not "typical" STAMP packets: --extra-padding
    // grows requests to MTU-probing sizes, and a request truncated here would
    // be answered wrong (or rejected) instead of echoed. One heap allocation
    // for the life of the loop.
    let mut buf = vec![0u8; crate::packets::MAX_UDP_PAYLOAD];
    // 512 bytes: TTL + TOS + PKTINFO plus the 64-byte SCM_TIMESTAMPING
    // cmsg (feature "hwtstamp") with headroom. IPv6 adds room for Hop-by-Hop,
    // Routing and both Destination Options positions (before and after Routing).
    // Hdr Ext Len 255 gives 2048 bytes plus up to 16 bytes of cmsg overhead each.
    let mut cmsg_buf = vec![0u8; if is_ipv6 { 512 + 4 * (2048 + 16) } else { 512 }];

    // One loop owns every send and its OPT_ID assignment, including burst copies.
    let mut replies = ReplyQueue::default();
    #[cfg(target_os = "linux")]
    let mut timer = deadline::DeadlineTimer::default();
    let budget = Arc::clone(&core.budget);
    let grace = Duration::from_millis(u64::from(conf.reflector_shutdown_grace_ms));
    let mut drain = ShutdownDrain::default();
    let mut mtu_cache = super::mtu::MtuCache::bound_to(bound_oif);
    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
    let mut tx_counter = 0u32;
    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
    let mut tx_id_map = std::collections::HashMap::<u32, TxCorrelation>::new();
    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
    let mut errqueue_suspect = false;

    let mut datagram_sender = DatagramSender::new(&tokio_socket);

    let shutdown = shared.shutdown.child_token();
    let mut cleanup = SessionCleanup::start(
        Arc::clone(&session_manager),
        conf.session_timeout,
        true, // Match the previous immediate interval tick.
        shutdown.clone(),
    )
    .map_err(|error| crate::StartupError::io("Cannot start session cleanup worker", error))?;
    // On future cancellation, stop this reflector before joining cleanup.
    let _stop_on_drop = shutdown.clone().drop_guard();

    // Sends the next copy of a reply, records its TX-timestamp correlation,
    // and requeues any later burst copies. This loop is the only sender, so
    // OPT_ID numbering follows send order.
    macro_rules! send_copy {
        ($queued:expr) => {{
            let mut queued = $queued;
            let transmission = &mut queued.transmission;
            #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
            let before = transmission.remaining;
            #[cfg(target_os = "linux")]
            let mut monitor_error = None;
            let sent = transmission.send_next_with_mtu(
                &counters,
                &shared.rate_limiter,
                |target, options, refresh| {
                    mtu_cache.payload_cap(local_addr, target, options, refresh)
                },
                |bytes, target, options| {
                    // Recheck even for delayed copies and retries. The only
                    // send owner also owns the link monitor, without a lock.
                    #[cfg(target_os = "linux")]
                    if let Some(inventory) = lag.as_mut() {
                        let mark = options
                            .lag_mark
                            .ok_or_else(|| std::io::Error::other("missing LAG mark"))?;
                        match inventory.ready(mark) {
                            Ok(true) => (),
                            Ok(false) => {
                                return Err(std::io::Error::other("LAG member unavailable"))
                            }
                            Err(error) => {
                                monitor_error = Some(error);
                                return Err(std::io::Error::other("LAG monitor invalidated"));
                            }
                        }
                    }
                    datagram_sender.send(bytes, target, options)
                },
            );
            #[cfg(target_os = "linux")]
            if let Some(error) = monitor_error {
                return Err(crate::StartupError::config(error));
            }
            #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
            if let (Some(sequence), true) = (sent, kernel_ts.tx_kernel) {
                tx_id_map.insert(
                    tx_counter,
                    TxCorrelation {
                        session: Arc::downgrade(&transmission.session),
                        sequence,
                        trace: transmission.trace_paced_send(tx_counter, before),
                    },
                );
                tx_counter = tx_counter.wrapping_add(1);
            }
            #[cfg(not(all(feature = "hwtstamp", target_os = "linux")))]
            let _ = sent;
            replies.schedule_next(queued);
        }};
    }

    loop {
        if drain.finished(std::time::Instant::now(), budget.is_empty()) {
            drop(replies); // Account for every unsent copy before printing stats.
            let result = cleanup.finish();
            print_reflector_stats(&counters, &session_manager, start_time, output_format);
            return result
                .map_err(|error| crate::StartupError::io("Session cleanup failed", error));
        }
        // Apply kernel TX timestamps that arrived on the error queue since
        // the last iteration: correct the Follow-Up Telemetry record of the
        // matching reflection (RFC 8972 §4.7 reports the *previous* reply's
        // TX time, so the one-iteration delay is inherent to the TLV).
        #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
        // The error queue only fills after sends, so skip the syscall when no
        // send awaits a timestamp, unless an empty readable wakeup suggests
        // leftover error-queue messages.
        if kernel_ts.tx_kernel && (!tx_id_map.is_empty() || errqueue_suspect) {
            errqueue_suspect = false;
            crate::hwtstamp::visit_tx_timestamps(
                tokio_socket.as_raw_fd(),
                conf.clock_source,
                |report, raw| {
                    let Some(entry) = tx_id_map.get(&report.opt_id) else {
                        return;
                    };
                    if entry.trace {
                        tracing::debug!(target: "stamp_suite::pacing",
                            id = report.opt_id, hardware = raw.hardware,
                            secs = raw.secs, nanos = raw.nanos, "type12_stamp");
                    }
                    let updated = entry.session.upgrade().is_some_and(|session| {
                        session.correct_reflection_timestamp_with_method(
                            entry.sequence,
                            report.timestamp,
                            report.method(),
                        )
                    });
                    // A later hardware report still measures this copy even
                    // when a subsequent send has replaced its Follow-Up record.
                    if report.hardware || !kernel_ts.tx_hw || !(updated || entry.trace) {
                        tx_id_map.remove(&report.opt_id);
                    }
                },
            );
            if tx_id_map.len() > 4096 {
                // Defensive: timestamps stopped arriving (e.g. qdisc drops);
                // don't let the correlation map grow unbounded.
                log::debug!("TX-timestamp map overflow; clearing {}", tx_id_map.len());
                tx_id_map.clear();
            }
        }

        // Cleanup runs independently of socket readiness and burst traffic.
        // Keep queued replies and shutdown fairly scheduled under load.
        tokio::select! {
            _ = async {
                if let Some(deadline) = replies.deadline() {
                    #[cfg(target_os = "linux")]
                    timer.wait_until(deadline).await;
                    #[cfg(not(target_os = "linux"))]
                    tokio::time::sleep_until(deadline.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if let Some(queued) = replies.pop_due() {
                    send_copy!(queued);
                }
                continue;
            }
            result = tokio_socket.readable(), if drain.deadline().is_none() => {
                if let Err(e) = result {
                    crate::warn_throttled!("Failed to wait for readable: {}", e);
                    continue;
                }
            }

            _ = shutdown.cancelled(), if drain.deadline().is_none() => {
                drain.begin(std::time::Instant::now(), grace);
                continue;
            }

            _ = async {
                if let Some(at) = drain.deadline() {
                    tokio::time::sleep_until(at.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => { continue; }
        }

        // Drain a bounded batch per wakeup; the bound keeps timers, shutdown
        // and queued burst copies serviced under sustained load.
        for received in 0..RECV_BATCH {
            // Complete at least one receive on this turn, but don't spend
            // the rest of the batch processing past a burst deadline.
            if received > 0
                && replies
                    .deadline()
                    .is_some_and(|at| at <= std::time::Instant::now())
            {
                break;
            }
            // Keep ancillary metadata while letting Tokio clear cached readiness
            // when recvmsg reaches EAGAIN. Calling the raw syscall alone leaves
            // readable() ready forever after the first datagram is consumed.
            let mut iov = [IoSliceMut::new(&mut buf)];

            match tokio_socket.try_io(tokio::io::Interest::READABLE, || {
                recvmsg::<SockaddrStorage>(
                    tokio_socket.as_raw_fd(),
                    &mut iov,
                    Some(&mut cmsg_buf),
                    MsgFlags::MSG_DONTWAIT,
                )
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
            }) {
                Ok(msg) => {
                    let len = msg.bytes;
                    let src_storage = msg.address;

                    let Ok(cmsgs) = msg.cmsgs() else {
                        // MSG_CTRUNC can also hide TTL, packet info or a LAG mark.
                        counters.record_drop("processing_rejected");
                        crate::warn_throttled!("Truncated ancillary data, skipping packet");
                        continue;
                    };
                    let metadata = extract_ip_metadata(cmsgs, header_buffer.as_mut());
                    let ttl = match metadata.ttl {
                        Some(t) => t,
                        None => {
                            // Count it, so a missing TTL never drops traffic
                            // silently. It never reaches the rate limit, so
                            // like a rate-limited packet it is not counted
                            // as received.
                            counters.record_drop("processing_rejected");
                            crate::warn_throttled!("Failed to extract TTL from packet, skipping");
                            continue;
                        }
                    };

                    // Extract TOS (DSCP/ECN) from control messages
                    let (received_dscp, received_ecn) = metadata
                        .tos
                        .map(|tos| (crate::tos::Tos(tos).dscp(), crate::tos::Tos(tos).ecn()))
                        .unwrap_or((0, 0));

                    // Extract actual destination address from packet info (for Location TLV).
                    // Falls back to configured bind address if pktinfo is unavailable.
                    let pktinfo = metadata.destination;
                    let (dst_addr, ingress_interface) =
                        pktinfo.unwrap_or((conf.local_addr, conf.local_scope_id));
                    // Only Linux can pin a reply to this interface (RFC 9503 §4.1.1).
                    let ingress_ifindex = pktinfo
                        .map(|(_, index)| index)
                        .filter(|&index| cfg!(target_os = "linux") && index != 0);
                    let packet_local_addr = crate::net_scope::received_endpoint(
                        dst_addr,
                        local_addr.port(),
                        ingress_interface,
                    );

                    // Extract the kernel receive timestamp (T2) when enabled.
                    #[cfg(feature = "hwtstamp")]
                    let (rx_timestamp, rx_method) = if kernel_ts.rx_kernel {
                        match metadata.timestamp {
                            Some(k) => (
                                Some(crate::time::timestamp_from_parts(
                                    k.secs,
                                    k.nanos,
                                    conf.clock_source,
                                )),
                                if k.hardware {
                                    crate::tlv::TimestampMethod::HwAssist
                                } else {
                                    crate::tlv::TimestampMethod::SwLocal
                                },
                            ),
                            None => (None, crate::tlv::TimestampMethod::SwLocal),
                        }
                    } else {
                        (None, crate::tlv::TimestampMethod::SwLocal)
                    };

                    // Convert source address for session lookup and response
                    let src_addr: SocketAddr = match src_storage {
                        Some(ref src) => {
                            if let Some(v4) = src.as_sockaddr_in() {
                                std::net::SocketAddrV4::new(v4.ip(), v4.port()).into()
                            } else if let Some(v6) = src.as_sockaddr_in6() {
                                crate::net_scope::received_endpoint(
                                    v6.ip().into(),
                                    v6.port(),
                                    if v6.scope_id() != 0 {
                                        v6.scope_id()
                                    } else {
                                        ingress_interface
                                    },
                                )
                            } else {
                                crate::warn_throttled!("Unknown source address type");
                                continue;
                            }
                        }
                        None => {
                            crate::warn_throttled!("No source address available");
                            continue;
                        }
                    };

                    #[cfg(target_os = "linux")]
                    let member = if let Some(inventory) = lag.as_mut() {
                        let key = crate::session_identity::SessionKey {
                            client: src_addr,
                            local: packet_local_addr,
                            ssid: super::peek_ssid(&buf[..len], core.settings.use_auth),
                            sender_micro_session_id: None,
                        };
                        let member = inventory
                            .resolve(key, metadata.mark.value())
                            .map_err(crate::StartupError::config)?;
                        if ingress_ifindex != Some(bound_oif) || member.is_none() {
                            counters.record_drop("processing_rejected");
                            continue;
                        }
                        member
                    } else {
                        None
                    };
                    let packet = ReceivedPacket {
                        data: &buf[..len],
                        src: src_addr,
                        dst_addr,
                        local: packet_local_addr,
                        ttl,
                        dscp: received_dscp,
                        ecn: received_ecn,
                        ingress_ifindex,
                        #[cfg(target_os = "linux")]
                        member,
                        src_mac: None, // a UDP socket does not see the link layer
                        // IPv4 on a dual-stack socket has no IPv6 extension chain.
                        captured_headers: metadata
                            .headers
                            .filter(|_| src_addr.ip().to_canonical().is_ipv6()),
                        #[cfg(feature = "hwtstamp")]
                        rx_timestamp,
                        #[cfg(not(feature = "hwtstamp"))]
                        rx_timestamp: None,
                        #[cfg(feature = "hwtstamp")]
                        rx_method,
                        #[cfg(not(feature = "hwtstamp"))]
                        rx_method: crate::tlv::TimestampMethod::SwLocal,
                    };
                    // The first copy goes out now; only later burst copies wait
                    // in the deadline queue.
                    if let Some(transmission) = core.ingest(&packet) {
                        send_copy!(transmission);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // try_io cleared stale readiness; the next iteration can
                    // sleep while still servicing shutdown/error-queue work.
                    #[cfg(all(feature = "hwtstamp", target_os = "linux"))]
                    {
                        errqueue_suspect |= received == 0;
                    }
                    #[cfg(not(all(feature = "hwtstamp", target_os = "linux")))]
                    let _ = received;
                    break;
                }
                Err(e) => {
                    crate::warn_throttled!("Receive error: {}", e);
                    break;
                }
            }
        }
    }
}

/// Type 13 pairs selectors in wire order. A missing option could shift all
/// subsequent matches, so ignore even enabled options if any setup step fails.
#[cfg(target_os = "linux")]
fn enable_ipv6_options(mut enable: impl FnMut(libc::c_int) -> std::io::Result<()>) -> bool {
    for (option, name) in [
        (libc::IPV6_RECVHOPOPTS, "IPV6_RECVHOPOPTS"),
        (libc::IPV6_RECVDSTOPTS, "IPV6_RECVDSTOPTS"),
        (libc::IPV6_RECVRTHDR, "IPV6_RECVRTHDR"),
    ] {
        if let Err(err) = enable(option) {
            log::warn!("Failed to set {name}: {err} (Type 13 capture disabled on this socket)");
            return false;
        }
    }
    true
}

/// Destination metadata includes an interface index only where the OS supplies one.
#[derive(Default)]
struct IpMetadata<'a> {
    ttl: Option<u8>,
    tos: Option<u8>,
    destination: Option<(IpAddr, u32)>,
    #[cfg(feature = "hwtstamp")]
    timestamp: Option<crate::hwtstamp::KernelTimestamp>,
    #[cfg(target_os = "linux")]
    mark: crate::lag::ReceiveMark,
    headers: Option<&'a super::CapturedHeaders>,
}

/// Decode the first value of each kind in a single pass. In particular, avoid
/// decoding (and copying) unknown ancillary records once for each IP field.
fn extract_ip_metadata(
    cmsgs: impl Iterator<Item = ControlMessageOwned>,
    mut headers: Option<&mut super::CapturedHeaders>,
) -> IpMetadata<'_> {
    let mut meta = IpMetadata::default();
    if let Some(buffer) = headers.as_deref_mut() {
        buffer.ipv6_ext_headers.clear();
    }
    for cmsg in cmsgs {
        match cmsg {
            #[cfg(target_os = "linux")]
            ControlMessageOwned::Ipv4Ttl(ttl) => {
                meta.ttl.get_or_insert(ttl.clamp(0, 255) as u8);
            }
            #[cfg(target_os = "freebsd")]
            ControlMessageOwned::Ipv4Ttl(ttl) => {
                meta.ttl.get_or_insert(ttl);
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            ControlMessageOwned::Ipv6HopLimit(hops) => {
                meta.ttl.get_or_insert(hops.clamp(0, 255) as u8);
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            ControlMessageOwned::Ipv4Tos(tos) => {
                meta.tos.get_or_insert(tos);
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            ControlMessageOwned::Ipv6TClass(class) => {
                meta.tos.get_or_insert(class.clamp(0, 255) as u8);
            }
            #[cfg(target_os = "linux")]
            ControlMessageOwned::Unknown(ref raw) => {
                meta.mark.observe(&cmsg);
                let header = &raw.cmsg_header;
                let is_ext = header.cmsg_level == libc::IPPROTO_IPV6
                    && matches!(
                        header.cmsg_type,
                        libc::IPV6_HOPOPTS | libc::IPV6_DSTOPTS | libc::IPV6_RTHDR
                    );
                if is_ext {
                    if let Some(buffer) = headers.as_deref_mut() {
                        let bytes = &raw.data_bytes;
                        if let Some((_, [])) = crate::ipv6_ext::take_options(bytes) {
                            buffer.ipv6_ext_headers.extend_from_slice(bytes);
                        } else {
                            // Never pair a later header with the missing record's selector.
                            headers = None;
                        }
                    }
                }
            }
            #[cfg(target_os = "macos")]
            ControlMessageOwned::Unknown(raw) => {
                let level = raw.cmsg_header.cmsg_level;
                let kind = raw.cmsg_header.cmsg_type;
                let data = &raw.data_bytes;
                if meta.ttl.is_none() {
                    meta.ttl = darwin_hop_value(level, kind, data);
                }
                if meta.tos.is_none() {
                    meta.tos = darwin_tos_value(level, kind, data);
                }
            }
            #[cfg(target_os = "freebsd")]
            ControlMessageOwned::Ipv4RecvDstAddr(addr) => {
                // IP_RECVDSTADDR carries an in_addr without an interface index.
                meta.destination.get_or_insert((ipv4_destination(addr), 0));
            }
            #[cfg(not(target_os = "freebsd"))]
            ControlMessageOwned::Ipv4PacketInfo(info) => {
                // ipi_ifindex is signed on Linux and unsigned on macOS.
                #[allow(clippy::useless_conversion)]
                let index = u32::try_from(info.ipi_ifindex).unwrap_or(0);
                meta.destination
                    .get_or_insert((ipv4_destination(info.ipi_addr), index));
            }
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                let addr = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                meta.destination
                    .get_or_insert((IpAddr::V6(addr), info.ipi6_ifindex));
            }
            #[cfg(feature = "hwtstamp")]
            other if meta.timestamp.is_none() => {
                meta.timestamp =
                    crate::hwtstamp::extract_kernel_rx_timestamp(std::iter::once(other));
            }
            _ => continue,
        }
    }
    if let Some(buffer) = headers {
        meta.headers = Some(buffer);
    }
    meta
}

fn ipv4_destination(addr: libc::in_addr) -> IpAddr {
    // s_addr already contains network-order bytes.
    IpAddr::V4(Ipv4Addr::from(addr.s_addr.to_ne_bytes()))
}

#[cfg(any(target_os = "macos", test))]
fn darwin_tos_value(level: i32, kind: i32, data: &[u8]) -> Option<u8> {
    match (level, kind) {
        (libc::IPPROTO_IP, libc::IP_RECVTOS) | (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
            match data {
                [a, b, c, d, ..] => Some(i32::from_ne_bytes([*a, *b, *c, *d]).clamp(0, 255) as u8),
                _ => data.first().copied(),
            }
        }
        _ => None,
    }
}

// Darwin sends IPv4 TTL as one byte under IP_RECVTTL and IPv6 Hop Limit as
// an int under IPV6_HOPLIMIT. Other metadata at the same level is not a TTL.
#[cfg(any(target_os = "macos", test))]
fn darwin_hop_value(level: i32, kind: i32, data: &[u8]) -> Option<u8> {
    match (level, kind) {
        (libc::IPPROTO_IP, libc::IP_RECVTTL) if data.len() == 1 => Some(data[0]),
        (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => {
            let bytes: [u8; 4] = data.try_into().ok()?;
            u8::try_from(i32::from_ne_bytes(bytes)).ok()
        }
        _ => None,
    }
}

#[test]
fn darwin_hop_metadata_rejects_unrelated_or_malformed_controls() {
    assert_eq!(
        darwin_hop_value(libc::IPPROTO_IP, libc::IP_RECVTTL, &[37]),
        Some(37)
    );
    assert_eq!(
        darwin_hop_value(
            libc::IPPROTO_IPV6,
            libc::IPV6_HOPLIMIT,
            &255i32.to_ne_bytes()
        ),
        Some(255)
    );
    assert_eq!(
        darwin_hop_value(libc::IPPROTO_IP, libc::IP_RECVTOS, &[184]),
        None
    );
    assert_eq!(
        darwin_hop_value(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &184i32.to_ne_bytes()),
        None
    );
    for bytes in [
        &[][..],
        &[37][..],
        &(-1i32).to_ne_bytes()[..],
        &256i32.to_ne_bytes()[..],
    ] {
        assert_eq!(
            darwin_hop_value(libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT, bytes),
            None
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn receiver_exit_joins_cleanup_without_cancelling_its_parent_on_abort() {
        use clap::Parser;

        for address in ["127.0.0.1", "::1"] {
            for timeout in ["0", "300"] {
                for abort in [false, true] {
                    let conf = Configuration::parse_from([
                        "stamp-suite",
                        "--is-reflector",
                        "--local-addr",
                        address,
                        "--local-port",
                        "0",
                        "--session-timeout",
                        timeout,
                    ]);
                    let shared = Arc::new(super::super::create_shared_state(&conf).unwrap());
                    let weak = Arc::downgrade(&shared.session_manager);
                    let socket = std::net::UdpSocket::bind(conf.local_socket_addr()).unwrap();
                    let bound = socket.local_addr().unwrap();
                    let receiver_state = Arc::clone(&shared);
                    let task = tokio::spawn(async move {
                        run_receiver_with_socket(&conf, &receiver_state, socket).await
                    });
                    let _stop_on_failure = shared.shutdown.clone().drop_guard();
                    let client = UdpSocket::bind((address.parse::<IpAddr>().unwrap(), 0))
                        .await
                        .unwrap();
                    let packet = crate::packets::PacketUnauthenticated {
                        sequence_number: 1,
                        timestamp: 0,
                        error_estimate: 0,
                        ssid: 7,
                        mbz: [0; 28],
                    };
                    client.send_to(&packet.to_bytes(), bound).await.unwrap();
                    let mut response = [0; 128];
                    tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut response))
                        .await
                        .unwrap()
                        .unwrap();
                    if abort {
                        task.abort();
                        assert!(task.await.unwrap_err().is_cancelled());
                        assert!(!shared.shutdown.is_cancelled());
                    } else {
                        shared.shutdown.cancel();
                        tokio::time::timeout(Duration::from_secs(5), task)
                            .await
                            .unwrap()
                            .unwrap()
                            .unwrap();
                    }
                    drop(shared);
                    assert!(
                        weak.upgrade().is_none(),
                        "cleanup retained the manager after receiver exit"
                    );
                }
            }
        }
    }

    #[test]
    fn ipv4_pktinfo_extraction_preserves_octet_order() {
        for ip in [Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 55)] {
            let addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            };
            #[cfg(target_os = "freebsd")]
            let (cmsg, index) = (ControlMessageOwned::Ipv4RecvDstAddr(addr), 0);
            #[cfg(not(target_os = "freebsd"))]
            let (cmsg, index) = (
                ControlMessageOwned::Ipv4PacketInfo(libc::in_pktinfo {
                    ipi_ifindex: 7,
                    ipi_spec_dst: libc::in_addr { s_addr: 0 },
                    ipi_addr: addr,
                }),
                7,
            );
            let meta = extract_ip_metadata(std::iter::once(cmsg), None);
            assert_eq!(meta.destination, Some((IpAddr::V4(ip), index)));
            assert_eq!(meta.ttl, None);
            assert_eq!(meta.tos, None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_capture_requires_every_socket_option() {
        let options = [
            libc::IPV6_RECVHOPOPTS,
            libc::IPV6_RECVDSTOPTS,
            libc::IPV6_RECVRTHDR,
        ];
        for failed in 0..=options.len() {
            let mut attempted = Vec::new();
            let active = enable_ipv6_options(|option| {
                attempted.push(option);
                if Some(&option) == options.get(failed) {
                    Err(std::io::ErrorKind::Unsupported.into())
                } else {
                    Ok(())
                }
            });
            assert_eq!(active, failed == options.len());
            assert_eq!(attempted, &options[..(failed + 1).min(options.len())]);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_capture_is_complete_and_scoped_to_one_datagram() {
        use ::nix::sys::socket::UnknownCmsg;
        let record = |kind, bytes: &[u8]| {
            ControlMessageOwned::Unknown(UnknownCmsg {
                cmsg_header: libc::cmsghdr {
                    cmsg_level: libc::IPPROTO_IPV6,
                    cmsg_type: kind,
                    cmsg_len: std::mem::size_of::<libc::cmsghdr>() + bytes.len(),
                },
                data_bytes: bytes.to_vec(),
            })
        };
        let first = record(libc::IPV6_HOPOPTS, &[43, 0, 1, 4, 0, 0, 0, 0]);
        let last = record(libc::IPV6_DSTOPTS, &[17, 0, 1, 4, 0, 0, 0, 0]);
        let mut buffer = super::super::CapturedHeaders::default();
        for middle in [
            &[60][..],
            &[60, 1, 0, 0, 0, 0, 0, 0],
            &[60, 0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let records = [
                first.clone(),
                record(libc::IPV6_RTHDR, middle),
                last.clone(),
                ControlMessageOwned::Ipv6HopLimit(64),
            ];
            let meta = extract_ip_metadata(records.into_iter(), Some(&mut buffer));
            assert_eq!(meta.ttl, Some(64));
            assert!(meta.headers.is_none());
        }
        let records = [
            first,
            record(libc::IPV6_RTHDR, &[60, 0, 4, 0, 0, 0, 0, 0]),
            last,
        ];
        assert!(extract_ip_metadata(records.clone().into_iter(), None)
            .headers
            .is_none());
        let meta = extract_ip_metadata(records.into_iter(), Some(&mut buffer));
        let bytes = &meta.headers.unwrap().ipv6_ext_headers;
        assert_eq!(
            bytes,
            &[43, 0, 1, 4, 0, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0]
        );
        let capacity = bytes.capacity();
        let meta = extract_ip_metadata(std::iter::empty(), Some(&mut buffer));
        let empty = &meta.headers.unwrap().ipv6_ext_headers;
        assert!(empty.is_empty());
        assert_eq!(empty.capacity(), capacity);
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn ip_metadata_preserves_first_values_and_ipv6_scope() {
        use ControlMessageOwned::*;
        let meta = extract_ip_metadata(
            [Ipv4Tos(0), Ipv4Ttl(0), Ipv4Ttl(255), Ipv4Tos(186)].into_iter(),
            None,
        );
        assert_eq!(
            (meta.ttl, meta.tos, meta.destination),
            (Some(0), Some(0), None)
        );

        let info = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: Ipv6Addr::LOCALHOST.octets(),
            },
            ipi6_ifindex: 9,
        };
        let meta = extract_ip_metadata(
            [Ipv6PacketInfo(info), Ipv6TClass(186), Ipv6HopLimit(255)].into_iter(),
            None,
        );
        assert_eq!((meta.ttl, meta.tos), (Some(255), Some(186)));
        assert_eq!(meta.destination, Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 9)));
    }

    #[test]
    fn darwin_tos_accepts_byte_and_native_int() {
        assert_eq!(
            darwin_tos_value(libc::IPPROTO_IP, libc::IP_RECVTOS, &[186]),
            Some(186)
        );
        assert_eq!(
            darwin_tos_value(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &255i32.to_ne_bytes()),
            Some(255)
        );
        assert_eq!(
            darwin_tos_value(libc::IPPROTO_IP, libc::IP_RECVTTL, &[64]),
            None
        );
        assert_eq!(
            darwin_tos_value(libc::IPPROTO_IP, libc::IP_RECVTOS, &[]),
            None
        );
    }
}
