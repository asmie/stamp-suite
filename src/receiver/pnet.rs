//! Receiver implementation using pnet for raw packet capture with real TTL.
//!
//! Requires raw socket capabilities (root/CAP_NET_RAW on Linux).
//!
//! Uses `spawn_blocking` to run the blocking packet capture loop on a dedicated
//! thread, preventing starvation of the async runtime.

use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering as AtomicOrdering,
    time::{Duration, Instant},
};

use pnet::{
    datalink::{self, Channel::Ethernet, Config, DataLinkReceiver, NetworkInterface},
    packet::{
        ethernet::{EtherTypes, EthernetPacket},
        ip::IpNextHeaderProtocols,
        ipv4::Ipv4Packet,
        ipv6::Ipv6Packet,
        udp::UdpPacket,
        Packet,
    },
};

use std::sync::Arc;

use crate::{
    configuration::Configuration,
    packets::UDP_HEADER_SIZE,
    shutdown::CancellationToken,
    tlv::{IPV4_FIXED_HEADER_SIZE, IPV6_FIXED_HEADER_SIZE},
};

use super::{
    cleanup::SessionCleanup,
    ingest::{ReceivedPacket, ReflectorCore, ReflectorSettings},
    print_reflector_stats,
    transmit::{DatagramSender, QueuedTransmission, ReplyBudget, ReplyQueue, ShutdownDrain},
    ReceiverSharedState, ReflectorCounters,
};

/// Context for sending STAMP responses in pnet mode.
struct PnetSendContext {
    send_socket_v4: Option<std::net::UdpSocket>,
    send_socket_v6: Option<std::net::UdpSocket>,
    /// Interface the reply sockets are bound to with `--interface`, 0 when
    /// unbound; route-MTU lookups must follow it.
    bound_oif: u32,
}

fn bind_reply_socket(address: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    if address.is_ipv4() {
        return std::net::UdpSocket::bind(address);
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    // Separate family sockets must coexist even on wildcard binds. Captured
    // IPv4 traffic is sent through the IPv4 owner, never a mapped IPv6 send.
    socket.set_only_v6(true)?;
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// The configured family is required; the other family is best effort.
/// Retain the primary socket while binding the secondary to its actual port.
fn bind_reply_sockets(
    conf: &Configuration,
) -> Result<(PnetSendContext, SocketAddr), crate::StartupError> {
    let requested = conf.local_socket_addr();
    let primary = bind_reply_socket(requested)
        .map_err(|e| crate::StartupError::io(format!("Cannot bind to address {requested}"), e))?;
    let bound = primary
        .local_addr()
        .map_err(|e| crate::StartupError::io("Cannot get bound reply address", e))?;
    let secondary_address = match requested {
        SocketAddr::V4(_) => (std::net::Ipv6Addr::UNSPECIFIED, bound.port()).into(),
        SocketAddr::V6(_) => (std::net::Ipv4Addr::UNSPECIFIED, bound.port()).into(),
    };
    let secondary = match bind_reply_socket(secondary_address) {
        Ok(socket) => Some(socket),
        Err(error) => {
            log::debug!("Reply socket {secondary_address} unavailable: {error}");
            None
        }
    };
    let sockets = if bound.is_ipv4() {
        PnetSendContext {
            send_socket_v4: Some(primary),
            send_socket_v6: secondary,
            bound_oif: 0,
        }
    } else {
        PnetSendContext {
            send_socket_v4: secondary,
            send_socket_v6: Some(primary),
            bound_oif: 0,
        }
    };
    Ok((sockets, bound))
}

/// How often an unknown destination may trigger a fresh address enumeration.
const LOCAL_ADDRESS_REFRESH: Duration = Duration::from_secs(1);

/// Destination addresses the pnet reflector answers.
///
/// Capture sees every frame the interface receives, including traffic routed
/// through this host. A kernel UDP socket only receives datagrams addressed
/// to the host, so the IP destination must be one of the host's addresses:
/// the bound address in its own family, or any local address otherwise.
struct LocalDestinations {
    bound: IpAddr,
    host: Vec<IpAddr>,
    refreshed: Instant,
    enumerate: fn() -> Vec<IpAddr>,
}

impl LocalDestinations {
    fn new(bound: IpAddr, enumerate: fn() -> Vec<IpAddr>, now: Instant) -> Self {
        let host = enumerate();
        if host.is_empty() {
            log::warn!(
                "Cannot list local addresses; the pnet reflector drops requests \
                 to addresses other than its bound one until the list can be read"
            );
        }
        Self {
            bound,
            host,
            refreshed: now,
            enumerate,
        }
    }

    /// Addresses can be added while the reflector runs, so a miss re-reads
    /// the list, at most once per [`LOCAL_ADDRESS_REFRESH`].
    fn accepts(&mut self, destination: IpAddr, now: Instant) -> bool {
        if !self.bound.is_unspecified() && self.bound.is_ipv4() == destination.is_ipv4() {
            return destination == self.bound;
        }
        if self.host.contains(&destination) {
            return true;
        }
        if now.saturating_duration_since(self.refreshed) < LOCAL_ADDRESS_REFRESH {
            return false;
        }
        self.host = (self.enumerate)();
        self.refreshed = now;
        self.host.contains(&destination)
    }
}

/// Everything the blocking capture loop owns.
struct CaptureConfig {
    core: ReflectorCore,
    interface_index: u32,
    /// Only the capture thread uses this; a miss may refresh it.
    destinations: std::cell::RefCell<LocalDestinations>,
    queue_capacity: usize,
    shutdown_grace: Duration,
    local_port: u16,
    /// Child of the process shutdown token; also cancelled when the
    /// capture or transmit side stops.
    shutdown: CancellationToken,
}

/// Interface properties needed for macOS special handling.
/// Extracted from NetworkInterface since it's not Send.
struct InterfaceProps {
    is_up: bool,
    is_broadcast: bool,
    is_loopback: bool,
    is_point_to_point: bool,
}

fn matches_capture_interface(conf: &Configuration, iface: &NetworkInterface) -> bool {
    let has_addr = if conf.local_addr.is_unspecified() {
        // Capture APIs may advertise unspecified addresses. Those do not
        // identify an interface; wildcard capture needs an explicit name.
        conf.interface.is_some()
    } else {
        iface.ips.iter().any(|ip| ip.ip() == conf.local_addr)
    };
    conf.interface
        .as_deref()
        .is_none_or(|name| iface.name == name)
        && (conf.local_scope_id == 0 || iface.index == conf.local_scope_id)
        && has_addr
}

/// Runs the STAMP Session Reflector using pnet for raw packet capture.
///
/// Captures packets at the datalink layer to extract the real TTL value.
/// Requires elevated privileges (root or CAP_NET_RAW on Linux).
///
/// The blocking packet capture loop runs in a dedicated thread via `spawn_blocking`
/// to prevent starvation of the async runtime (e.g., metrics server).
pub async fn run_receiver(
    conf: &Configuration,
    shared: &ReceiverSharedState,
) -> Result<(), crate::StartupError> {
    if conf.lag_members.is_some() {
        return Err(crate::StartupError::config(
            "--lag-members requires the Linux nix reflector backend",
        ));
    }
    // Connected senders require the reply source port to match the selected
    // receive endpoint, including a port assigned by the kernel for zero.
    let (mut send_ctx, local_addr) = bind_reply_sockets(conf)?;
    shared
        .listen_port
        .store(local_addr.port(), std::sync::atomic::Ordering::Relaxed);
    for socket in send_ctx
        .send_socket_v4
        .iter()
        .chain(send_ctx.send_socket_v6.iter())
    {
        crate::net_policy::set_hops(socket)
            .map_err(|e| crate::StartupError::io("Cannot set reply TTL/Hop Limit 255", e))?;
        if let Some(name) = conf.interface.as_deref() {
            crate::net_policy::bind_to_interface(socket, name).map_err(|e| {
                crate::StartupError::io(format!("Cannot bind to interface {name}"), e)
            })?;
        }
        socket
            .set_nonblocking(true)
            .map_err(|e| crate::StartupError::io("Cannot make reply socket nonblocking", e))?;
    }

    // Key and policy errors are reported before capture-driver discovery.
    let settings = ReflectorSettings::from_config(conf, shared, false)?;

    // Interface discovery can itself depend on capture-driver availability.
    // Report ordinary socket and key failures before consulting that driver.
    // `--interface` selects the capture interface by name; the local
    // address, unless it is a wildcard, must still be one of its addresses.
    // Find the interface matching --interface (if given) and the local address.
    let interfaces = datalink::interfaces();
    let interface = interfaces
        .into_iter()
        .find(|iface| matches_capture_interface(conf, iface));

    let Some(interface) = interface else {
        return Err(crate::StartupError::config(
            match conf.interface.as_deref() {
                Some(name) => format!("No interface {name} with IP address {}", conf.local_addr),
                None => format!("No interface found with IP address {}", conf.local_addr),
            },
        ));
    };

    // Extract interface properties for macOS special handling (NetworkInterface is not Send)
    let iface_props = InterfaceProps {
        is_up: interface.is_up(),
        is_broadcast: interface.is_broadcast(),
        is_loopback: interface.is_loopback(),
        is_point_to_point: interface.is_point_to_point(),
    };

    // Validate keys and bind ordinary sockets before opening privileged capture.
    // Bound shutdown polling independently of session expiry, including timeout=0.
    let read_timeout = Some(Duration::from_millis(100));
    let config = Config {
        // A full non-jumbo IPv6 packet can exceed 64 KiB once its fixed
        // header and link/capture headers are included. The 4 KiB default
        // truncates valid large probes before IP/UDP validation sees them.
        read_buffer_size: 128 * 1024,
        read_timeout,
        // Frames addressed to other hosts are not for this reflector; see
        // `LocalDestinations` for traffic routed through this host.
        promiscuous: false,
        #[cfg(target_os = "linux")]
        socket_fd: incoming_only_capture_socket(),
        ..Default::default()
    };

    let (_, rx) = match datalink::channel(&interface, config) {
        Ok(Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => {
            return Err(crate::StartupError::config(format!(
                "Unhandled channel type for interface {}",
                interface.name
            )));
        }
        Err(e) => {
            return Err(crate::StartupError::io(
                format!("Unable to create capture channel on {}", interface.name),
                e,
            ));
        }
    };

    let session_manager = Arc::clone(&shared.session_manager);

    super::HeaderCapture {
        raw_tunnel_depth: Some(MAX_IP_TUNNEL_DEPTH),
        ipv6_options: true,
    }
    .report(conf, local_addr);
    log::info!(
        "STAMP Reflector listening on {} (pnet mode, real TTL)",
        local_addr
    );

    let shutdown = shared.shutdown.child_token();
    let counters = Arc::clone(&shared.counters);
    let start_time = shared.start_time;
    let output_format = conf.output_format;

    // `--interface` bound the reply sockets to the capture interface, so
    // route-MTU lookups for replies must use it too.
    if conf.interface.is_some() {
        send_ctx.bound_oif = interface.index;
    }
    let capture_config = CaptureConfig {
        core: ReflectorCore::new(settings, shared, conf.reflector_queue_capacity as usize),
        interface_index: interface.index,
        destinations: std::cell::RefCell::new(LocalDestinations::new(
            conf.local_addr,
            super::local_addrs::enumerate_interface_addresses,
            Instant::now(),
        )),
        queue_capacity: conf.reflector_queue_capacity as usize,
        shutdown_grace: Duration::from_millis(u64::from(conf.reflector_shutdown_grace_ms)),
        local_port: local_addr.port(),
        shutdown: shutdown.clone(),
    };

    let mut cleanup = SessionCleanup::start(
        Arc::clone(&session_manager),
        conf.session_timeout,
        false, // Wait one interval before the first scan, as before.
        shutdown.clone(),
    )
    .map_err(|error| crate::StartupError::io("Cannot start session cleanup worker", error))?;
    // Dropping this future stops capture/sending before joining cleanup.
    let _stop_on_drop = shutdown.drop_guard();

    // Spawn the blocking packet capture loop on a dedicated thread.
    // This prevents starvation of the async runtime which may be running
    // other tasks like the metrics HTTP server.
    let result = tokio::task::spawn_blocking(move || {
        run_capture_loop(rx, capture_config, send_ctx, iface_props);
    })
    .await;

    let cleanup_result = cleanup.finish();
    print_reflector_stats(&counters, &session_manager, start_time, output_format);
    // A normal shutdown (a signal or the control API) returns Ok. A panicked
    // capture thread returns an error so main exits non-zero and a
    // supervisor can restart the reflector.
    result.map_err(|e| crate::StartupError::service("Capture thread terminated abnormally", e))?;
    cleanup_result.map_err(|error| crate::StartupError::io("Session cleanup failed", error))
}

struct TransmitWorker {
    handle: Option<std::thread::JoinHandle<()>>,
    shutdown: CancellationToken,
}
impl TransmitWorker {
    fn join(&mut self) {
        if self
            .handle
            .take()
            .is_some_and(|worker| worker.join().is_err())
        {
            log::error!("reflector transmission worker panicked");
        }
    }
}
impl Drop for TransmitWorker {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.join();
    }
}

/// The blocking packet capture loop, run on a dedicated thread.
fn run_capture_loop(
    mut rx: Box<dyn DataLinkReceiver>,
    config: CaptureConfig,
    send_ctx: PnetSendContext,
    iface_props: InterfaceProps,
) {
    let (transmitter, receiver) = std::sync::mpsc::sync_channel(config.queue_capacity);
    let tx_counters = Arc::clone(&config.core.counters);
    let tx_limiter = Arc::clone(&config.core.rate_limiter);
    let tx_shutdown = config.shutdown.clone();
    let tx_budget = Arc::clone(&config.core.budget);
    let grace = config.shutdown_grace;
    let worker = std::thread::spawn(move || {
        // A transmit worker that exits for any reason also stops capture.
        let _stop = tx_shutdown.clone().drop_guard();
        run_transmit_loop(
            receiver,
            send_ctx,
            &tx_counters,
            &tx_limiter,
            &tx_shutdown,
            &tx_budget,
            grace,
        )
    });
    let mut worker = TransmitWorker {
        handle: Some(worker),
        shutdown: config.shutdown.clone(),
    };

    loop {
        if config.shutdown.is_cancelled() {
            break;
        }

        match rx.next() {
            Ok(packet) => {
                // Loopback and point-to-point interfaces on Apple platforms
                // deliver IP packets without an Ethernet header. For loopback,
                // pnet's BPF backend replaces the 4-byte DLT_NULL header with
                // a zeroed placeholder (see `bpf_loopback_ip_offset`);
                // point-to-point packets start at the IP header.
                if cfg!(any(
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "tvos"
                )) && iface_props.is_up
                    && !iface_props.is_broadcast
                    && (iface_props.is_loopback || iface_props.is_point_to_point)
                {
                    let payload_offset = if iface_props.is_loopback {
                        bpf_loopback_ip_offset(packet)
                    } else {
                        Some(0)
                    };
                    if let Some(ip) = payload_offset
                        .and_then(|offset| packet.get(offset..))
                        .filter(|ip| !ip.is_empty())
                    {
                        let version = ip[0] >> 4;
                        if version == 4 || version == 6 {
                            handle_ip_packet(ip, version, None, &config, &transmitter);
                            continue;
                        }
                    }
                }
                let Some(ethernet) = EthernetPacket::new(packet) else {
                    continue; // Malformed frame, skip
                };
                handle_packet(&ethernet, &config, &transmitter);
            }
            Err(e) => {
                // read_timeout makes timeouts routine; keep polling shutdown.
                if e.kind() != std::io::ErrorKind::TimedOut
                    && e.kind() != std::io::ErrorKind::WouldBlock
                {
                    crate::warn_throttled!("Capture receive failed: {}", e);
                }
            }
        }
    }
    drop(transmitter);
    worker.join();
}

/// Find the IP header after pnet's loopback DLT_NULL placeholder.
/// pnet_datalink 0.35 pads to bpf_hdr alignment: 12 bytes on 64-bit macOS,
/// not an Ethernet header's 14. IPv4/IPv6 start with a nonzero version
/// byte, so scan the first 16 bytes. Return None if no header is found.
fn bpf_loopback_ip_offset(frame: &[u8]) -> Option<usize> {
    const MAX_PLACEHOLDER: usize = 16;
    frame
        .iter()
        .take(MAX_PLACEHOLDER + 1)
        .position(|&octet| octet != 0)
}

/// Opens the AF_PACKET socket for capture with outgoing frames ignored.
///
/// Linux shows a loopback datagram to packet sockets twice, once leaving and
/// once arriving, so without this a request sent over `lo` is reflected
/// twice. `PACKET_IGNORE_OUTGOING` needs Linux 4.20; on older kernels the
/// duplicate remains. Returns `None` if the socket cannot be created, letting
/// pnet open its own and report the error. pnet takes ownership of the fd.
#[cfg(target_os = "linux")]
fn incoming_only_capture_socket() -> Option<i32> {
    use nix::libc;
    let protocol = i32::from((libc::ETH_P_ALL as u16).to_be());
    // SAFETY: socket(2) with constant arguments; the result is checked.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, protocol) };
    if fd < 0 {
        return None;
    }
    let one: libc::c_int = 1;
    // SAFETY: `fd` is a valid socket and `one` outlives the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_IGNORE_OUTGOING,
            std::ptr::addr_of!(one).cast(),
            std::mem::size_of_val(&one) as libc::socklen_t,
        )
    };
    if rc < 0 {
        log::warn!(
            "PACKET_IGNORE_OUTGOING unavailable ({}); loopback requests may be reflected twice",
            std::io::Error::last_os_error()
        );
    }
    Some(fd)
}

/// IP protocol numbers for the two IP-in-IP tunnel encapsulations.
const PROTO_IPV4_IN_IP: u8 = 4;
const PROTO_IPV6_IN_IP: u8 = 41;
/// Cap on IP-in-IP nesting we descend, to bound work on adversarial packets.
const MAX_IP_TUNNEL_DEPTH: usize = 4;

fn handle_packet(
    ethernet: &EthernetPacket,
    config: &CaptureConfig,
    transmitter: &std::sync::mpsc::SyncSender<QueuedTransmission>,
) {
    let version = match ethernet.get_ethertype() {
        EtherTypes::Ipv4 => 4,
        EtherTypes::Ipv6 => 6,
        _ => return,
    };
    let src_mac = ethernet.get_source().octets();
    handle_ip_packet(
        ethernet.payload(),
        version,
        Some(src_mac),
        config,
        transmitter,
    );
}

fn handle_ip_packet(
    ip: &[u8],
    version: u8,
    src_mac: Option<[u8; 6]>,
    config: &CaptureConfig,
    transmitter: &std::sync::mpsc::SyncSender<QueuedTransmission>,
) {
    let (udp, mut pkt) = match checked_udp(ip, version) {
        Some(Captured::Udp(udp, pkt)) => (udp, pkt),
        Some(Captured::FirstFragment { src, dst, dst_port }) => {
            if addressed_to_reflector(config, dst_port, dst) {
                record_fragment_drop(config, src);
            }
            return;
        }
        None => return,
    };
    if !addressed_to_reflector(config, udp.get_destination(), pkt.dst_addr) {
        return;
    }
    pkt.src =
        crate::net_scope::received_endpoint(pkt.src.ip(), udp.get_source(), config.interface_index);
    pkt.src_mac = src_mac;
    handle_stamp_packet(udp.payload(), &pkt, config, transmitter);
}

/// Whether a datagram to `port` at `dst` is for this reflector: its UDP port
/// and a local destination, as a UDP socket would accept.
fn addressed_to_reflector(config: &CaptureConfig, port: u16, dst: IpAddr) -> bool {
    port == config.local_port
        && config
            .destinations
            .borrow_mut()
            .accepts(dst, Instant::now())
}

/// Count a fragmented request as dropped. Capture sees each IP fragment
/// separately and does not reassemble them, so the datagram cannot be
/// answered. It is counted once, on its first fragment, the only one that
/// carries the UDP header. Like a rate-limited packet it never reaches the
/// rate limit, so it is not counted as received.
fn record_fragment_drop(config: &CaptureConfig, src: IpAddr) {
    let counters = &config.core.counters;
    counters.record_drop("fragmented");
    crate::warn_throttled!(
        "Dropped a fragmented request from {src}: the pnet backend does not reassemble IP fragments. Lower the probe size to fit the path MTU."
    );
}

/// What the capture parser found in one IP packet.
enum Captured<'a> {
    /// A complete UDP datagram with valid framing and checksum.
    Udp(UdpPacket<'a>, PacketMeta),
    /// The first fragment (offset 0, More Fragments set) of a UDP datagram.
    /// Its UDP checksum covers the whole datagram and is not checked.
    FirstFragment {
        src: IpAddr,
        dst: IpAddr,
        dst_port: u16,
    },
}

/// The destination port of a first fragment whose upper-layer protocol is
/// UDP. Later fragments carry no UDP header and give `None`, as does a
/// first fragment too short to hold the destination port.
fn first_udp_fragment<'a>(
    first: bool,
    proto: u8,
    upper: &[u8],
    src: IpAddr,
    dst: IpAddr,
) -> Option<Captured<'a>> {
    if !first || proto != IpNextHeaderProtocols::Udp.0 {
        return None;
    }
    let port = upper.get(2..4)?;
    Some(Captured::FirstFragment {
        src,
        dst,
        dst_port: u16::from_be_bytes([port[0], port[1]]),
    })
}

/// Validate IP framing and the innermost UDP checksum before STAMP admission.
/// Capture sockets bypass kernel UDP validation. Zero checksums are deliberately
/// unsupported in both families; no checksum-offload bypass is inferred here.
/// Fragments are never answered; a first UDP fragment is reported so the
/// caller can count it.
fn checked_udp(mut bytes: &[u8], mut version: u8) -> Option<Captured<'_>> {
    let mut captured = super::CapturedHeaders {
        fixed_headers: Vec::new(),
        ipv6_ext_headers: Vec::new(),
    };
    for _ in 0..=MAX_IP_TUNNEL_DEPTH {
        let (src, dst, ttl, tos, proto, offset, end) = if version == 4 {
            let ip = Ipv4Packet::new(bytes)?;
            // IHL counts 32-bit words; 20 bytes is the minimum IPv4 header.
            let ihl = usize::from(ip.get_header_length()) * 4;
            let end = usize::from(ip.get_total_length());
            if ip.get_version() != 4
                || ihl < IPV4_FIXED_HEADER_SIZE
                || end < ihl
                || end > bytes.len()
                || pnet::packet::ipv4::checksum(&ip) != ip.get_checksum()
            {
                return None;
            }
            // A fragment has a nonzero offset or the More Fragments bit
            // (bit 0 of pnet's 3-bit flags field).
            let fragment_offset = ip.get_fragment_offset();
            if fragment_offset != 0 || ip.get_flags() & 1 != 0 {
                return first_udp_fragment(
                    fragment_offset == 0,
                    ip.get_next_level_protocol().0,
                    &bytes[ihl..end],
                    IpAddr::V4(ip.get_source()),
                    IpAddr::V4(ip.get_destination()),
                );
            }
            captured.fixed_headers.push(bytes[..ihl].to_vec());
            (
                IpAddr::V4(ip.get_source()),
                IpAddr::V4(ip.get_destination()),
                ip.get_ttl(),
                crate::tos::Tos::new(ip.get_dscp(), ip.get_ecn()).0,
                ip.get_next_level_protocol().0,
                ihl,
                end,
            )
        } else {
            let ip = Ipv6Packet::new(bytes)?;
            // Fixed header plus Payload Length. A zero Payload Length is
            // either empty or a jumbogram; both are rejected.
            let end = IPV6_FIXED_HEADER_SIZE + usize::from(ip.get_payload_length());
            if ip.get_version() != 6 || end > bytes.len() || end == IPV6_FIXED_HEADER_SIZE {
                return None;
            }
            let ip = Ipv6Packet::new(&bytes[..end])?;
            captured
                .fixed_headers
                .push(bytes[..IPV6_FIXED_HEADER_SIZE].to_vec());
            let (ext, next, offset) = extract_ipv6_ext_headers(&ip);
            if offset > end {
                return None;
            }
            // The walk passes atomic fragments, so a Fragment header here
            // belongs to a real fragment (or is truncated).
            if next.0 == FRAGMENT {
                let fragment = bytes.get(offset..end).filter(|f| f.len() >= 8)?;
                // Fragment Offset is the high 13 bits of octets 2..4.
                let first = fragment[2] == 0 && fragment[3] & 0xf8 == 0;
                // Headers may precede UDP in the fragmentable part.
                let (_, proto, walked) = walk_ipv6_ext_header_chain(&fragment[8..], fragment[0]);
                return first_udp_fragment(
                    first,
                    proto,
                    &fragment[8 + walked..],
                    IpAddr::V6(ip.get_source()),
                    IpAddr::V6(ip.get_destination()),
                );
            }
            captured.ipv6_ext_headers.extend_from_slice(ext);
            (
                IpAddr::V6(ip.get_source()),
                IpAddr::V6(ip.get_destination()),
                ip.get_hop_limit(),
                ip.get_traffic_class(),
                next.0,
                offset,
                end,
            )
        };
        let upper = bytes.get(offset..end)?;
        if proto == IpNextHeaderProtocols::Udp.0 {
            let udp = UdpPacket::new(upper)?;
            let len = usize::from(udp.get_length());
            // The UDP Length covers the header and must match the IP payload
            // exactly.
            if len < UDP_HEADER_SIZE || len != upper.len() || udp.get_checksum() == 0 {
                return None;
            }
            let checksum = match (src, dst) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    pnet::packet::udp::ipv4_checksum(&udp, &src, &dst)
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    pnet::packet::udp::ipv6_checksum(&udp, &src, &dst)
                }
                _ => return None,
            };
            // A computed zero is transmitted as all ones (RFC 768).
            let checksum = if checksum == 0 { u16::MAX } else { checksum };
            if checksum != udp.get_checksum() {
                static WARNED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !WARNED.swap(true, AtomicOrdering::Relaxed) {
                    crate::warn_throttled!("Raw capture UDP checksum validation failed; corrupt and checksum-offload partial frames are rejected. Use a capture point with completed wire checksums.");
                }
                return None;
            }
            let pkt = PacketMeta {
                src: SocketAddr::new(src, udp.get_source()),
                dst_addr: dst,
                ttl,
                dscp: crate::tos::Tos(tos).dscp(),
                ecn: crate::tos::Tos(tos).ecn(),
                captured,
                src_mac: None,
            };
            return Some(Captured::Udp(udp, pkt));
        }
        version = match proto {
            PROTO_IPV4_IN_IP => 4,
            PROTO_IPV6_IN_IP => 6,
            _ => return None,
        };
        bytes = upper;
    }
    None
}

/// Walk IPv6 headers after the 40-byte fixed header; return their wire
/// bytes, final Next Header protocol and upper-layer payload offset
/// (ext-hdr-26 §§3.1, 4.1). Capture HBH (0), Routing (43, including SRH),
/// Fragment (44) and Destination Options (60), keeping each Next Header.
/// Lengths are (HdrExtLen + 1) * 8, except Fragment (8 bytes).
/// Stop at AH (51, different length encoding), ESP (50, encrypted), or
/// an upper-layer protocol.
fn extract_ipv6_ext_headers<'a>(
    header: &'a Ipv6Packet<'_>,
) -> (&'a [u8], pnet::packet::ip::IpNextHeaderProtocol, usize) {
    use pnet::packet::ip::IpNextHeaderProtocol;

    let (out, final_next, walked) =
        walk_ipv6_ext_header_chain(header.payload(), header.get_next_header().0);
    (
        out,
        IpNextHeaderProtocol(final_next),
        // Fixed header plus the walked extension-header bytes.
        IPV6_FIXED_HEADER_SIZE + walked,
    )
}

const HOP_BY_HOP: u8 = 0;
const ESP: u8 = 50;
const AUTH_HEADER: u8 = 51;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DESTINATION_OPTS: u8 = 60;

/// Returns the on-wire length in octets of the extension header of type
/// `hdr_type` whose bytes begin at `rec`, or `None` if `hdr_type` is not a
/// captured extension header (upper-layer protocol, AH, ESP, …) or `rec` is too
/// short to determine the length.
fn ext_header_len(hdr_type: u8, rec: &[u8]) -> Option<usize> {
    match hdr_type {
        // Generic option/routing container: length = (Hdr Ext Len + 1) * 8.
        HOP_BY_HOP | DESTINATION_OPTS | ROUTING => {
            let hdr_ext_len = *rec.get(1)? as usize;
            Some((hdr_ext_len + 1) * 8)
        }
        // Fragment header is always exactly 8 octets (RFC 8200 §4.5); its
        // second octet is Reserved, not a length field.
        FRAGMENT => Some(8),
        // AH's length is in a different unit and ESP's payload is encrypted, so
        // neither can be reflected; the walk terminates here.
        AUTH_HEADER | ESP => None,
        // Upper-layer protocol (e.g. UDP) or anything else: not an ext header.
        _ => None,
    }
}

/// Pure core of [`extract_ipv6_ext_headers`], operating on the IPv6 payload
/// bytes and the fixed header's Next Header value. Returns the captured
/// extension-header bytes (verbatim), the final Next Header value, and the
/// number of payload bytes consumed by the walked headers. Borrow the contiguous
/// prefix so each accepted chain is copied only once, including nested IPv6.
fn walk_ipv6_ext_header_chain(payload: &[u8], first_next: u8) -> (&[u8], u8, usize) {
    let mut this_header_type = first_next;
    let mut offset = 0usize;

    loop {
        let rec = &payload[offset..];
        let Some(len) = ext_header_len(this_header_type, rec) else {
            break; // Upper-layer protocol, AH, ESP, or unrecognised → stop.
        };
        // Need at least 2 bytes for the Next Header + Hdr Ext Len fields and
        // the full declared length to be present.
        if rec.len() < 2 || rec.len() < len || len == 0 {
            break;
        }
        // This header's own Next Header field (byte 0) names the FOLLOWING
        // header. Emit the header verbatim.
        // Fragment (44): bytes 2..4 hold the 13-bit Fragment Offset, two
        // reserved bits and the M flag (mask 0xf9 skips the reserved bits).
        // Only an atomic fragment (offset 0, M = 0) is walked past.
        if this_header_type == 44 && (rec[2] != 0 || rec[3] & 0xf9 != 0) {
            break; // No reassembly at the capture layer; only atomic fragments proceed.
        }
        let this_next = rec[0];
        this_header_type = this_next;
        offset += len;
    }

    (&payload[..offset], this_header_type, offset)
}

/// Per-packet metadata extracted from IP/UDP headers.
struct PacketMeta {
    src: SocketAddr,
    dst_addr: IpAddr,
    ttl: u8,
    dscp: u8,
    ecn: u8,
    /// Raw IP-layer bytes for draft-ietf-ippm-stamp-ext-hdr TLV reflection
    /// (Types 13/14). Captured at the datalink layer; always available
    /// when using this backend.
    captured: super::CapturedHeaders,
    /// Source MAC of the Ethernet frame; `None` without an Ethernet header.
    src_mac: Option<[u8; 6]>,
}

fn handle_stamp_packet(
    data: &[u8],
    pkt: &PacketMeta,
    config: &CaptureConfig,
    transmitter: &std::sync::mpsc::SyncSender<QueuedTransmission>,
) {
    if config.shutdown.is_cancelled() {
        return;
    }
    let packet = ReceivedPacket {
        data,
        src: pkt.src,
        dst_addr: pkt.dst_addr,
        local: crate::net_scope::received_endpoint(
            pkt.dst_addr,
            config.local_port,
            config.interface_index,
        ),
        ttl: pkt.ttl,
        dscp: pkt.dscp,
        ecn: pkt.ecn,
        // Capture runs on one interface; only Linux can pin replies to it.
        ingress_ifindex: (cfg!(target_os = "linux") && config.interface_index != 0)
            .then_some(config.interface_index),
        src_mac: pkt.src_mac,
        captured_headers: Some(&pkt.captured),
        rx_timestamp: None,
        rx_method: crate::tlv::TimestampMethod::SwLocal,
    };
    if let Some(transmission) = config.core.ingest(&packet) {
        // The shared reservation also bounds the handoff channel. Never block
        // capture; a closed/full handoff drops and accounts for the owned work.
        let _ = transmitter.try_send(transmission);
    }
}

/// Own both sending sockets and interleave burst deadlines with new requests.
fn run_transmit_loop(
    receiver: std::sync::mpsc::Receiver<QueuedTransmission>,
    sockets: PnetSendContext,
    counters: &ReflectorCounters,
    limiter: &super::RateLimiter,
    shutdown: &CancellationToken,
    budget: &Arc<ReplyBudget>,
    grace: Duration,
) {
    let mut mtu_cache = super::mtu::MtuCache::bound_to(sockets.bound_oif);
    run_transmit_loop_with_mtu(
        receiver,
        sockets,
        counters,
        limiter,
        shutdown,
        budget,
        grace,
        |local, target, options, refresh| mtu_cache.payload_cap(local, target, options, refresh),
    );
}

// Keep scheduler tests independent of platform route discovery while retaining
// the same queue, sockets, transmit policy and shutdown path as production.
#[allow(clippy::too_many_arguments)]
fn run_transmit_loop_with_mtu(
    receiver: std::sync::mpsc::Receiver<QueuedTransmission>,
    sockets: PnetSendContext,
    counters: &ReflectorCounters,
    limiter: &super::RateLimiter,
    shutdown: &CancellationToken,
    budget: &Arc<ReplyBudget>,
    grace: Duration,
    mut payload_cap: impl FnMut(
        std::net::SocketAddr,
        std::net::SocketAddr,
        &super::transmit::SendOptions,
        bool,
    ) -> std::io::Result<usize>,
) {
    let local_v4 = sockets
        .send_socket_v4
        .as_ref()
        .and_then(|s| s.local_addr().ok());
    let local_v6 = sockets
        .send_socket_v6
        .as_ref()
        .and_then(|s| s.local_addr().ok());
    let mut sender_v4 = sockets.send_socket_v4.as_ref().map(DatagramSender::new);
    let mut sender_v6 = sockets.send_socket_v6.as_ref().map(DatagramSender::new);
    let mut replies = ReplyQueue::default();
    let mut drain = ShutdownDrain::default();
    let mut disconnected = false;
    loop {
        if shutdown.is_cancelled() || disconnected {
            drain.begin(Instant::now(), grace);
        }
        if drain.finished(Instant::now(), budget.is_empty()) {
            break;
        }
        // Admit at most one handoff each iteration so due bursts cannot starve
        // already reserved requests, even with sub-millisecond intervals.
        if !disconnected {
            match receiver.try_recv() {
                Ok(work) => replies.push_at(work, Instant::now()),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    continue;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(mut queued) = replies.pop_due() {
            let transmission = &mut queued.transmission;
            transmission.send_next_with_mtu(
                counters,
                limiter,
                |target, options, refresh| {
                    let local = if target.is_ipv4() { local_v4 } else { local_v6 };
                    let local = local.ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::AddrNotAvailable,
                            "reply socket unavailable",
                        )
                    })?;
                    payload_cap(local, target, options, refresh)
                },
                |data, target, options| {
                    let sender = if target.is_ipv4() {
                        sender_v4.as_mut()
                    } else {
                        sender_v6.as_mut()
                    };
                    sender
                        .ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::AddrNotAvailable,
                                "reply socket unavailable",
                            )
                        })?
                        .send(data, target, options)
                },
            );
            replies.schedule_next(queued);
            continue;
        }
        let wait = replies.deadline().map_or(Duration::from_millis(250), |at| {
            at.saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250))
        });
        let wait = drain.deadline().map_or(wait, |at| {
            wait.min(at.saturating_duration_since(Instant::now()))
        });
        if disconnected {
            std::thread::sleep(wait);
            continue;
        }
        match receiver.recv_timeout(wait) {
            Ok(transmission) => replies.push_at(transmission, Instant::now()),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => disconnected = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receiver::transmit::Transmission;
    use crate::{clock_format::ClockFormat, receiver::create_shared_state};

    fn capture_conf(address: &str) -> Configuration {
        Configuration::parse_from([
            "test",
            "--is-reflector",
            "--local-addr",
            address,
            "--remote-addr",
            if address.contains(':') {
                "::1"
            } else {
                "127.0.0.1"
            },
        ])
    }

    fn capture_adapter() -> NetworkInterface {
        NetworkInterface {
            name: "capture-test".into(),
            description: String::new(),
            index: 7,
            mac: None,
            // Capture APIs can advertise an unspecified address, which is
            // adapter metadata rather than a configured local endpoint.
            ips: ["0.0.0.0/0", "::/0", "192.0.2.10/24", "2001:db8::10/64"]
                .map(|address| address.parse().unwrap())
                .to_vec(),
            flags: 0,
        }
    }

    #[test]
    fn capture_selection_rejects_unnamed_wildcards_even_if_advertised() {
        let iface = capture_adapter();
        for address in ["0.0.0.0", "::"] {
            assert!(!matches_capture_interface(&capture_conf(address), &iface));
        }
    }

    #[test]
    fn capture_selection_accepts_only_the_named_wildcard_interface() {
        let mut iface = capture_adapter();
        iface.ips.clear();
        for address in ["0.0.0.0", "::"] {
            let mut conf = capture_conf(address);
            conf.interface = Some(iface.name.clone());
            assert!(matches_capture_interface(&conf, &iface));
            conf.interface = Some("another-interface".into());
            assert!(!matches_capture_interface(&conf, &iface));
        }
    }

    #[test]
    fn capture_selection_requires_concrete_address_ownership_and_name() {
        let iface = capture_adapter();
        for (address, owned) in [
            ("192.0.2.10", true),
            ("192.0.2.11", false),
            ("2001:db8::10", true),
            ("2001:db8::11", false),
        ] {
            let mut conf = capture_conf(address);
            assert_eq!(matches_capture_interface(&conf, &iface), owned);
            conf.interface = Some(iface.name.clone());
            assert_eq!(matches_capture_interface(&conf, &iface), owned);
            conf.interface = Some("another-interface".into());
            assert!(!matches_capture_interface(&conf, &iface));
        }
    }

    #[test]
    fn capture_selection_respects_scope_for_concrete_and_wildcard_addresses() {
        let iface = capture_adapter();
        for address in ["2001:db8::10", "::"] {
            let mut conf = capture_conf(address);
            conf.interface = Some(iface.name.clone());
            conf.local_scope_id = iface.index;
            assert!(matches_capture_interface(&conf, &iface));
            conf.local_scope_id = iface.index + 1;
            assert!(!matches_capture_interface(&conf, &iface));
        }
    }

    #[test]
    fn reply_socket_binding_retains_primary_endpoint_and_one_port() {
        for ip in ["127.0.0.1", "0.0.0.0", "::1", "::"] {
            let mut conf = Configuration::parse_from([
                "test",
                "--is-reflector",
                "--local-addr",
                ip,
                "--local-port",
                "0",
            ]);
            let (sockets, bound) = bind_reply_sockets(&conf).unwrap();
            assert_eq!(bound.ip(), conf.local_addr);
            assert_ne!(bound.port(), 0);
            assert!(if bound.is_ipv4() {
                sockets.send_socket_v4.is_some()
            } else {
                sockets.send_socket_v6.is_some()
            });
            for socket in sockets
                .send_socket_v4
                .iter()
                .chain(sockets.send_socket_v6.iter())
            {
                assert_eq!(socket.local_addr().unwrap().port(), bound.port());
            }
            if let Some(socket) = &sockets.send_socket_v6 {
                assert!(socket2::SockRef::from(socket).only_v6().unwrap());
            }
            conf.local_port = bound.port();
            let error = bind_reply_sockets(&conf)
                .err()
                .expect("retained primary socket must exclude a second bind");
            assert!(
                error.to_string().contains("Cannot bind to address"),
                "{error}"
            );
        }
    }
    #[test]
    fn bpf_loopback_ip_offset_skips_zeroed_placeholder() {
        let ipv4 = [0x45, 0x00, 0x00, 0x48];
        let ipv6 = [0x60, 0x00, 0x00, 0x00];
        // 12: pnet_datalink 0.35 on 64-bit macOS; 14 and 16: other alignments.
        for placeholder in [0, 12, 14, 16] {
            for ip in [&ipv4[..], &ipv6[..]] {
                let mut frame = vec![0u8; placeholder];
                frame.extend_from_slice(ip);
                assert_eq!(bpf_loopback_ip_offset(&frame), Some(placeholder));
            }
        }
        assert_eq!(bpf_loopback_ip_offset(&[0u8; 40]), None);
        assert_eq!(bpf_loopback_ip_offset(&[]), None);
    }

    #[test]
    fn transmit_worker_shutdown_finishes_or_cancels_reserved_bursts() {
        for (grace, interval, expected) in [
            (0, 1_000_000_000, 1),
            (80, 1_000_000_000, 1),
            (500, 80_000_000, 3),
        ] {
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let sockets = PnetSendContext {
                send_socket_v4: Some(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()),
                send_socket_v6: None,
                bound_oif: 0,
            };
            let counters = Arc::new(ReflectorCounters::new());
            let budget = ReplyBudget::new(1, Arc::clone(&counters));
            let shutdown = CancellationToken::new();
            let session = Arc::new(crate::session::Session::new(0));
            let response = super::super::StampResponse {
                tlv_processed: true,
                reflected_control: Some(super::super::ReflectedControlBehavior {
                    calculated_size: 44,
                    max_size: 1500,
                    extra_copies: 2,
                    interval_ns: interval,
                    suppress_reply_ext_headers: false,
                }),
                ..super::super::StampResponse::new(vec![0; 44])
            };
            let transmission = Transmission::new(
                response,
                Arc::clone(&session),
                peer.local_addr().unwrap(),
                ClockFormat::NTP,
                false,
                true,
                None,
                0,
                false,
            );
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            assert!(sender
                .send(budget.reserve().unwrap().attach(transmission))
                .is_ok());
            let (done_sender, done_receiver) = std::sync::mpsc::channel();
            let worker_counters = Arc::clone(&counters);
            let worker_budget = Arc::clone(&budget);
            let worker_shutdown = shutdown.clone();
            let worker = std::thread::spawn(move || {
                run_transmit_loop_with_mtu(
                    receiver,
                    sockets,
                    &worker_counters,
                    &super::super::RateLimiter::new(0),
                    &worker_shutdown,
                    &worker_budget,
                    Duration::from_millis(grace),
                    |_, _, _, _| Ok(1472),
                );
                done_sender.send(()).unwrap();
            });
            peer.recv_from(&mut [0; 128]).unwrap();
            shutdown.cancel();
            drop(sender); // Wake the worker without waiting for its periodic poll.
            assert!(done_receiver.recv_timeout(Duration::from_secs(2)).is_ok());
            worker.join().unwrap();
            assert_eq!(session.get_transmitted_count(), expected);
            assert_eq!(
                counters
                    .queued_replies_cancelled
                    .load(AtomicOrdering::Relaxed),
                u64::from(3 - expected)
            );
            assert!(budget.is_empty());
        }
    }

    #[test]
    fn transmit_worker_interleaves_requests_and_burst_deadlines() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let sockets = PnetSendContext {
            send_socket_v4: Some(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()),
            send_socket_v6: None,
            bound_oif: 0,
        };
        let counters = Arc::new(ReflectorCounters::new());
        let session = Arc::new(crate::session::Session::new(0));
        let shutdown = CancellationToken::new();
        let budget = ReplyBudget::new(4, Arc::clone(&counters));
        let worker_budget = Arc::clone(&budget);
        let (sender, receiver) = std::sync::mpsc::sync_channel(4);
        let worker_counters = Arc::clone(&counters);
        let worker_shutdown = shutdown.clone();
        let worker = std::thread::spawn(move || {
            run_transmit_loop_with_mtu(
                receiver,
                sockets,
                &worker_counters,
                &super::super::RateLimiter::new(0),
                &worker_shutdown,
                &worker_budget,
                Duration::ZERO,
                |_, _, _, _| Ok(1472),
            )
        });
        let make = |seq: u32, extra| {
            let mut data = vec![0; 44];
            data[..4].copy_from_slice(&seq.to_be_bytes());
            data[24..28].copy_from_slice(&seq.to_be_bytes());
            data[13] = 1;
            let response = super::super::StampResponse {
                tlv_processed: true,
                reflected_control: Some(super::super::ReflectedControlBehavior {
                    calculated_size: data.len(),
                    max_size: 1500,
                    extra_copies: extra,
                    interval_ns: 120_000_000,
                    suppress_reply_ext_headers: false,
                }),
                ..super::super::StampResponse::new(data)
            };
            Transmission::new(
                response,
                Arc::clone(&session),
                peer.local_addr().unwrap(),
                ClockFormat::NTP,
                false,
                true,
                None,
                0,
                false,
            )
        };
        assert!(sender
            .send(budget.reserve().unwrap().attach(make(7, 2)))
            .is_ok());
        let mut data = [0; 256];
        peer.recv_from(&mut data).unwrap();
        assert_eq!(u32::from_be_bytes(data[..4].try_into().unwrap()), 0);
        assert!(sender
            .send(budget.reserve().unwrap().attach(make(8, 0)))
            .is_ok());
        for (sequence, request) in [(1u32, 8u32), (2, 7), (3, 7)] {
            let previous = data[4..12].to_vec();
            peer.recv_from(&mut data).unwrap();
            assert_eq!(u32::from_be_bytes(data[..4].try_into().unwrap()), sequence);
            assert_eq!(
                u32::from_be_bytes(data[24..28].try_into().unwrap()),
                request
            );
            assert!(data[4..12] > previous[..]);
        }
        drop(sender);
        worker.join().unwrap();
        assert_eq!(session.get_transmitted_count(), 4);
        assert_eq!(session.get_last_reflection().0, 3);
        assert_eq!(counters.packets_reflected.load(AtomicOrdering::Relaxed), 4);
    }
    #[test]
    fn transmit_worker_drops_unknown_mtu_burst_and_keeps_serving() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let sockets = PnetSendContext {
            send_socket_v4: Some(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()),
            send_socket_v6: None,
            bound_oif: 0,
        };
        let counters = Arc::new(ReflectorCounters::new());
        let budget = ReplyBudget::new(2, Arc::clone(&counters));
        let session = Arc::new(crate::session::Session::new(0));
        let (sender, receiver) = std::sync::mpsc::sync_channel(2);
        for controlled in [true, false] {
            let mut data = vec![0; 44];
            data[24..28].copy_from_slice(&u32::from(controlled).to_be_bytes());
            let response = super::super::StampResponse {
                tlv_processed: true,
                reflected_control: controlled.then_some(super::super::ReflectedControlBehavior {
                    calculated_size: data.len(),
                    max_size: 1500,
                    extra_copies: 2,
                    interval_ns: 0,
                    suppress_reply_ext_headers: false,
                }),
                ..super::super::StampResponse::new(data)
            };
            let transmission = Transmission::new(
                response,
                Arc::clone(&session),
                peer.local_addr().unwrap(),
                ClockFormat::NTP,
                false,
                true,
                None,
                0,
                false,
            );
            assert!(sender
                .send(budget.reserve().unwrap().attach(transmission))
                .is_ok());
        }
        drop(sender);
        let mut lookups = 0;
        let mut mtu_cache = super::super::mtu::MtuCache::default();
        run_transmit_loop_with_mtu(
            receiver,
            sockets,
            &counters,
            &super::super::RateLimiter::new(0),
            &CancellationToken::new(),
            &budget,
            Duration::from_secs(1),
            |local, target, options, refresh| {
                lookups += 1;
                if cfg!(any(target_os = "linux", target_os = "windows")) {
                    // Exercise the same failure on platforms with discovery.
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "fixture: no route MTU",
                    ))
                } else {
                    // Verify the real unsupported route lookup on other platforms.
                    mtu_cache.payload_cap(local, target, options, refresh)
                }
            },
        );
        let mut data = [0; 128];
        let (len, _) = peer.recv_from(&mut data).unwrap();
        assert_eq!(len, 44);
        assert_eq!(&data[24..28], &0u32.to_be_bytes());
        let error = peer.recv_from(&mut data).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        assert_eq!(lookups, 1);
        assert_eq!(session.get_transmitted_count(), 1);
        assert_eq!(counters.packets_reflected.load(AtomicOrdering::Relaxed), 1);
        assert_eq!(counters.packets_dropped.load(AtomicOrdering::Relaxed), 1);
        assert_eq!(
            counters
                .queued_replies_cancelled
                .load(AtomicOrdering::Relaxed),
            0
        );
        assert!(budget.is_empty());
    }

    use clap::Parser;

    /// draft-ietf-ippm-stamp-ext-hdr-26 §4.2/§4.1: captured extension headers
    /// must be stored verbatim as on the wire. Byte 0 is the header's OWN Next
    /// Header field (naming what follows), NOT the header's own type (which is
    /// carried in the preceding Next Header pointer). This is what the
    /// reflector's eight-byte Requested selector matches against.
    #[test]
    fn extract_ipv6_ext_headers_stores_records_verbatim_on_wire() {
        // 40-byte IPv6 fixed header + one 8-byte Hop-by-Hop Options header.
        let mut buf = vec![0u8; 48];
        buf[0] = 0x60; // Version 6
        buf[4] = 0x00; // Payload Length hi
        buf[5] = 0x08; // Payload Length = 8 (the HBH header)
        buf[6] = 0; // Next Header = 0 (Hop-by-Hop Options): names the HBH header
        buf[7] = 64; // Hop Limit
                     // Hop-by-Hop Options header (on the wire, at offset 40):
        buf[40] = 17; // its OWN Next Header = 17 (UDP): names what follows
        buf[41] = 0; // HdrExtLen = 0 → (0 + 1) * 8 = 8 octets
        buf[42..48].copy_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6]);

        let pkt = Ipv6Packet::new(&buf).expect("valid IPv6 packet");
        let (records, final_next, payload_offset) = extract_ipv6_ext_headers(&pkt);

        assert_eq!(
            records,
            &[17, 0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6],
            "record byte 0 must be the header's own Next Header field (17=UDP), \
             not the header's type (0=HBH)"
        );
        assert_eq!(final_next.0, 17, "chain terminates at UDP");
        assert_eq!(payload_offset, 48, "40-byte fixed + 8-byte HBH");
    }

    /// draft-ietf-ippm-stamp-ext-hdr-26 §4.2 (rule 3) processes extension
    /// headers in order from the outermost. The walk must capture a Routing
    /// Header (type 43, including the Segment Routing Header, routing type 4)
    /// in order and continue to the upper layer.
    #[test]
    fn walk_captures_routing_header_including_srh() {
        // Chain: fixed(next=HBH) → HBH(8, next=Routing) → SRH(16, next=UDP).
        // SRH is a Routing Header with Routing Type 4.
        let mut payload = Vec::new();
        // HBH: next=Routing(43), HdrExtLen=0 ⇒ 8 octets.
        payload.extend_from_slice(&[43, 0, 0x01, 0x04, 0, 0, 0, 0]);
        // SRH (Routing): next=UDP(17), HdrExtLen=1 ⇒ 16 octets; routing type 4.
        payload.extend_from_slice(&[17, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let (out, final_next, walked) = walk_ipv6_ext_header_chain(&payload, HOP_BY_HOP);
        assert_eq!(walked, 24, "8-byte HBH + 16-byte SRH walked");
        assert_eq!(final_next, 17, "chain terminates at UDP");
        assert_eq!(out.as_ptr(), payload.as_ptr(), "borrow the original chain");
        // Two records captured verbatim, in order.
        assert_eq!(&out[..8], &payload[..8], "HBH captured first");
        assert_eq!(
            &out[8..24],
            &payload[8..24],
            "SRH captured second, in order"
        );
        assert_eq!(out[8], 17, "SRH record byte 0 is its own Next Header (UDP)");
        assert_eq!(out[10], 4, "SRH routing type 4 preserved verbatim");
    }

    /// A Fragment header (type 44) is a fixed 8 octets; its second byte is
    /// Reserved, not a Hdr Ext Len, so the walk must not treat it as a length.
    #[test]
    fn walk_captures_atomic_fragment_header_as_fixed_eight_octets() {
        // Fragment header: next=UDP(17), Reserved byte = 0xAB (must be ignored
        // for length purposes), then 6 more octets = 8 total.
        let payload = [17u8, 0xAB, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44];
        let (out, final_next, walked) = walk_ipv6_ext_header_chain(&payload, FRAGMENT);
        assert_eq!(walked, 8, "Fragment header is always 8 octets");
        assert_eq!(final_next, 17, "terminates at UDP");
        assert_eq!(out, &payload, "captured verbatim");
    }

    #[test]
    fn truncated_routing_header_after_hop_by_hop_cannot_reach_udp() {
        let mut packet = [0u8; 56];
        packet[0] = 0x60;
        packet[5] = 16;
        packet[6] = HOP_BY_HOP;
        packet[40] = 43;
        packet[48] = 17;
        packet[49] = 1; // 16-byte Routing header with only eight bytes available.
        assert!(checked_udp(&packet, 6).is_none());
    }

    /// The walk terminates at AH (51) and ESP (50): those cannot be reflected,
    /// so they are neither captured nor walked past.
    #[test]
    fn walk_terminates_at_ah_and_esp() {
        // fixed(next=AH) → nothing captured, final_next = AH.
        let ah_payload = [0u8; 16];
        let (out, final_next, walked) = walk_ipv6_ext_header_chain(&ah_payload, AUTH_HEADER);
        assert!(out.is_empty(), "AH is not captured");
        assert_eq!(final_next, AUTH_HEADER);
        assert_eq!(walked, 0);

        let (out, final_next, walked) = walk_ipv6_ext_header_chain(&ah_payload, ESP);
        assert!(out.is_empty(), "ESP is not captured");
        assert_eq!(final_next, ESP);
        assert_eq!(walked, 0);
    }

    /// An unnamed wildcard cannot select a capture interface, even when a
    /// driver advertises that wildcard among an adapter's addresses.
    ///
    /// Bind an ephemeral wildcard socket so socket setup succeeds before
    /// discovery rejects the unspecified capture selection.
    #[tokio::test]
    async fn run_receiver_fails_on_missing_interface() {
        for (address, remote) in [("0.0.0.0", "127.0.0.1"), ("::", "::1")] {
            for mode in ["O", "A"] {
                let conf = Configuration::parse_from([
                    "stamp-suite",
                    "--remote-addr",
                    remote,
                    "--local-addr",
                    address,
                    "--local-port",
                    "0",
                    "--auth-mode",
                    mode,
                    "--hmac-key",
                    "abababababababababababababababab",
                    "--is-reflector",
                ]);
                let shared = create_shared_state(&conf).unwrap();
                // The failure must be an error, not a clean exit, so main exits non-zero.
                let err = run_receiver(&conf, &shared)
                    .await
                    .expect_err("a missing capture interface is a startup failure");
                assert!(
                    err.to_string().contains("No interface found"),
                    "{address} mode={mode}: unexpected startup error: {err}"
                );
            }
        }
    }
}

#[cfg(test)]
mod revision13_tests {
    use super::*;
    use crate::receiver::create_shared_state;
    use clap::Parser;
    // Independent Internet checksum oracle for raw fixture bytes.
    fn checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += u32::from(pair[0]) * 256 + u32::from(*pair.get(1).unwrap_or(&0));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn ethernet_source_mac_reaches_location_reply_in_both_families() {
        for v6 in [false, true] {
            let conf = Configuration::parse_from([
                "stamp-suite",
                "--is-reflector",
                "--local-addr",
                if v6 { "::2" } else { "127.0.0.2" },
            ]);
            let (config, shared) = capture_config(&conf, Vec::new);
            let mac = [2, 17, 34, 51, 68, 85];
            let frame = location_frame(v6, mac, 2);
            let (send, receive) = std::sync::mpsc::sync_channel(8);
            handle_packet(&EthernetPacket::new(&frame).unwrap(), &config, &send);
            let mut queued = receive.try_recv().expect("capture must admit the request");
            let mut reply = Vec::new();
            assert!(queued
                .transmission
                .send_next(&shared.counters, &shared.rate_limiter, |bytes, _, _| {
                    reply.extend_from_slice(bytes);
                    Ok(bytes.len())
                })
                .is_some());
            assert_eq!(
                &reply[52..56],
                &[0, 2, 0, 8],
                "Source EUI-48 response header"
            );
            assert_eq!(&reply[56..62], &mac);
            assert_eq!(&reply[62..64], &[0, 0]);
        }
    }
    /// An Ethernet frame from 127.0.0.1 / ::1 carrying a Location request to
    /// UDP port 862 at 127.0.0.`last` / ::`last`.
    fn location_frame(v6: bool, mac: [u8; 6], last: u8) -> Vec<u8> {
        let mut probe = vec![0; 44];
        // Location request: ports plus an eight-byte Source MAC placeholder.
        probe.extend([0x80, 2, 0, 16, 0, 0, 0, 0, 0x80, 1, 0, 8]);
        probe.extend([0; 8]);
        let mut udp = vec![0xc0, 1, 3, 94, 0, 72, 0, 0];
        udp.extend(probe);
        let mut ip = packet(v6);
        ip.truncate(if v6 { 40 } else { 20 });
        ip[if v6 { 39 } else { 19 }] = last;
        let mut pseudo = if v6 {
            ip[4..6].copy_from_slice(&72u16.to_be_bytes());
            let mut pseudo = ip[8..40].to_vec();
            pseudo.extend([0, 0, 0, 72, 0, 0, 0, 17]);
            pseudo
        } else {
            ip[2..4].copy_from_slice(&92u16.to_be_bytes());
            ip[10..12].fill(0);
            let sum = checksum(&ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            let mut pseudo = ip[12..20].to_vec();
            pseudo.extend([0, 17, 0, 72]);
            pseudo
        };
        pseudo.extend(&udp);
        udp[6..8].copy_from_slice(&checksum(&pseudo).to_be_bytes());
        ip.extend(udp);
        let mut frame = vec![0; 6];
        frame.extend(mac);
        frame.extend(if v6 { [0x86, 0xdd] } else { [0x08, 0x00] });
        frame.extend(ip);
        frame
    }

    fn capture_config(
        conf: &Configuration,
        host: fn() -> Vec<IpAddr>,
    ) -> (CaptureConfig, crate::receiver::ReceiverSharedState) {
        let shared = create_shared_state(conf).unwrap();
        let settings = ReflectorSettings::from_config(conf, &shared, false).unwrap();
        let config = CaptureConfig {
            core: ReflectorCore::new(settings, &shared, 8),
            interface_index: 0,
            destinations: std::cell::RefCell::new(LocalDestinations::new(
                conf.local_addr,
                host,
                Instant::now(),
            )),
            queue_capacity: 8,
            shutdown_grace: Duration::ZERO,
            local_port: 862,
            shutdown: CancellationToken::new(),
        };
        (config, shared)
    }

    /// Routed traffic and frames for other hosts reach the capture socket.
    /// Only datagrams addressed to this host may be answered.
    #[test]
    fn capture_answers_only_local_destinations() {
        for v6 in [false, true] {
            for (bind, host, last, admitted) in [
                // A specific bind admits only itself in its family.
                (if v6 { "::2" } else { "127.0.0.2" }, false, 2, true),
                (if v6 { "::2" } else { "127.0.0.2" }, false, 3, false),
                (if v6 { "::2" } else { "127.0.0.2" }, true, 3, false),
                // A wildcard bind admits the host's addresses only.
                (if v6 { "::" } else { "0.0.0.0" }, true, 2, true),
                (if v6 { "::" } else { "0.0.0.0" }, true, 3, false),
                (if v6 { "::" } else { "0.0.0.0" }, false, 2, false),
            ] {
                let conf = Configuration::parse_from([
                    "stamp-suite",
                    "--is-reflector",
                    "--local-addr",
                    bind,
                ]);
                let addresses: fn() -> Vec<IpAddr> = if host {
                    || vec!["127.0.0.2".parse().unwrap(), "::2".parse().unwrap()]
                } else {
                    Vec::new
                };
                let (config, _shared) = capture_config(&conf, addresses);
                let frame = location_frame(v6, [2, 0, 0, 0, 0, 1], last);
                let (send, receive) = std::sync::mpsc::sync_channel(8);
                handle_packet(&EthernetPacket::new(&frame).unwrap(), &config, &send);
                assert_eq!(
                    receive.try_recv().is_ok(),
                    admitted,
                    "bind={bind} host={host} destination=.{last}"
                );
            }
        }
    }

    #[test]
    fn unknown_destination_refreshes_the_address_list_at_most_once_per_interval() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn enumerate() -> Vec<IpAddr> {
            match CALLS.fetch_add(1, Ordering::SeqCst) {
                0 => vec!["192.0.2.1".parse().unwrap()],
                _ => vec!["192.0.2.1".parse().unwrap(), "192.0.2.7".parse().unwrap()],
            }
        }
        let start = Instant::now();
        let added: IpAddr = "192.0.2.7".parse().unwrap();
        let mut destinations = LocalDestinations::new("0.0.0.0".parse().unwrap(), enumerate, start);
        // A specific address in the other family does not restrict IPv4.
        assert!(destinations.accepts("192.0.2.1".parse().unwrap(), start));
        assert!(!destinations.accepts(added, start + LOCAL_ADDRESS_REFRESH / 2));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1, "refreshed too early");
        assert!(destinations.accepts(added, start + LOCAL_ADDRESS_REFRESH));
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        assert!(destinations.accepts(added, start + LOCAL_ADDRESS_REFRESH));

        let mut mixed = LocalDestinations::new("::2".parse().unwrap(), Vec::new, start);
        assert!(!mixed.accepts("::3".parse().unwrap(), start + LOCAL_ADDRESS_REFRESH));
        assert!(mixed.accepts("::2".parse().unwrap(), start));
    }

    fn packet(v6: bool) -> Vec<u8> {
        let mut udp = vec![0xc0, 1, 3, 94, 0, 12, 0, 0, 1, 2, 3, 4];
        let mut ip = if v6 {
            let mut ip = vec![0; 40];
            ip[0] = 0x60;
            ip[5] = 12;
            ip[6] = 17;
            ip[7] = 254;
            ip[23] = 1;
            ip[39] = 2;
            ip
        } else {
            vec![
                0x45, 0, 0, 32, 0, 0, 0, 0, 254, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2,
            ]
        };
        let mut pseudo = if v6 {
            ip[8..40].to_vec()
        } else {
            ip[12..20].to_vec()
        };
        if v6 {
            pseudo.extend_from_slice(&[0, 0, 0, 12, 0, 0, 0, 17]);
        } else {
            pseudo.extend_from_slice(&[0, 17, 0, 12]);
        }
        pseudo.extend_from_slice(&udp);
        let sum = checksum(&pseudo);
        udp[6..8].copy_from_slice(&sum.to_be_bytes());
        if !v6 {
            let sum = checksum(&ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        ip.extend(udp);
        ip
    }
    #[test]
    fn capture_validates_checksums_lengths_addresses_and_fragments() {
        for v6 in [false, true] {
            let version = if v6 { 6 } else { 4 };
            let offset = if v6 { 40 } else { 20 };
            let bytes = packet(v6);
            let meta = udp_meta(checked_udp(&bytes, version));
            assert_eq!(meta.ttl, 254); // Lower received hop counts are admitted.
            for index in [offset + 6, offset + 8, if v6 { 23 } else { 12 }] {
                let mut corrupt = bytes.clone();
                corrupt[index] ^= 1;
                assert!(checked_udp(&corrupt, version).is_none());
            }
            let mut zero = bytes.clone();
            zero[offset + 6..offset + 8].fill(0);
            assert!(checked_udp(&zero, version).is_none());
            assert!(checked_udp(&bytes[..bytes.len() - 1], version).is_none());
            // A fragment is never answered, even when it holds the whole
            // datagram; only its UDP destination is reported.
            let first = fragment(v6, 0, true, 17, 862, 2);
            assert!(matches!(
                checked_udp(&first, version),
                Some(Captured::FirstFragment { dst_port: 862, .. })
            ));
        }
    }

    /// `packet(v6)` as a fragment: Fragment Offset in 8-octet units, the More
    /// Fragments flag, the upper-layer protocol, the UDP destination port and
    /// the destination's last octet. IPv6 gets a Fragment header.
    fn fragment(v6: bool, offset: u16, more: bool, proto: u8, port: u16, last: u8) -> Vec<u8> {
        let mut ip = packet(v6);
        if v6 {
            ip[6] = FRAGMENT;
            ip[5] += 8;
            ip[39] = last;
            let field = (offset << 3) | u16::from(more);
            let [high, low] = field.to_be_bytes();
            ip.splice(40..40, [proto, 0, high, low, 0, 0, 0, 1]);
            ip[50..52].copy_from_slice(&port.to_be_bytes());
        } else {
            let field = (u16::from(more) << 13) | offset;
            ip[6..8].copy_from_slice(&field.to_be_bytes());
            ip[9] = proto;
            ip[19] = last;
            ip[22..24].copy_from_slice(&port.to_be_bytes());
            ip[10..12].fill(0);
            let sum = checksum(&ip[..20]);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        ip
    }

    fn udp_meta(captured: Option<Captured<'_>>) -> PacketMeta {
        match captured {
            Some(Captured::Udp(_, meta)) => meta,
            Some(Captured::FirstFragment { .. }) => panic!("unexpected fragment"),
            None => panic!("rejected"),
        }
    }

    #[test]
    fn capture_reports_only_first_udp_fragments() {
        for v6 in [false, true] {
            let version = if v6 { 6 } else { 4 };
            let (src, dst): (IpAddr, IpAddr) = if v6 {
                ("::1".parse().unwrap(), "::2".parse().unwrap())
            } else {
                ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap())
            };
            let first = fragment(v6, 0, true, 17, 862, 2);
            match checked_udp(&first, version) {
                Some(Captured::FirstFragment {
                    src: s,
                    dst: d,
                    dst_port,
                }) => {
                    assert_eq!((s, d, dst_port), (src, dst, 862), "v6={v6}");
                }
                _ => panic!("first fragment not reported, v6={v6}"),
            }
            // Middle and last fragments carry no UDP header.
            for more in [true, false] {
                let later = fragment(v6, 185, more, 17, 862, 2);
                assert!(checked_udp(&later, version).is_none(), "v6={v6}");
            }
            // Other upper-layer protocols are not counted.
            let tcp = fragment(v6, 0, true, 6, 862, 2);
            assert!(checked_udp(&tcp, version).is_none(), "v6={v6}");
            if v6 {
                // Destination Options before UDP in the fragmentable part.
                let mut options = fragment(true, 0, true, DESTINATION_OPTS, 0, 2);
                options[5] += 8;
                options.splice(48..48, [17, 0, 1, 4, 0, 0, 0, 0]);
                options[58..60].copy_from_slice(&862u16.to_be_bytes());
                assert!(matches!(
                    checked_udp(&options, 6),
                    Some(Captured::FirstFragment { dst_port: 862, .. })
                ));
                // A truncated Fragment header is rejected.
                let mut short = packet(true)[..40].to_vec();
                short[4..6].copy_from_slice(&4u16.to_be_bytes());
                short[6] = FRAGMENT;
                short.extend([17, 0, 0, 1]);
                assert!(checked_udp(&short, 6).is_none());
            } else {
                // The IPv4 header checksum is still checked.
                let mut corrupt = first.clone();
                corrupt[10] ^= 1;
                assert!(checked_udp(&corrupt, 4).is_none());
            }
        }
    }

    #[test]
    fn fragmented_requests_are_counted_once_and_only_for_this_reflector() {
        for v6 in [false, true] {
            let conf = Configuration::parse_from([
                "stamp-suite",
                "--is-reflector",
                "--local-addr",
                if v6 { "::2" } else { "127.0.0.2" },
            ]);
            let (config, shared) = capture_config(&conf, Vec::new);
            let (send, receive) = std::sync::mpsc::sync_channel(8);
            let deliver = |ip: Vec<u8>| {
                let mut frame = vec![0; 6];
                frame.extend([2, 0, 0, 0, 0, 1]);
                frame.extend(if v6 { [0x86, 0xdd] } else { [0x08, 0x00] });
                frame.extend(ip);
                handle_packet(&EthernetPacket::new(&frame).unwrap(), &config, &send);
            };
            // One datagram: its first fragment is counted, the rest are not.
            deliver(fragment(v6, 0, true, 17, 862, 2));
            deliver(fragment(v6, 185, true, 17, 862, 2));
            deliver(fragment(v6, 370, false, 17, 862, 2));
            // Another port, another host, another protocol.
            deliver(fragment(v6, 0, true, 17, 863, 2));
            deliver(fragment(v6, 0, true, 17, 862, 3));
            deliver(fragment(v6, 0, true, 6, 862, 2));
            assert!(receive.try_recv().is_err(), "a fragment was queued");
            let counters = &shared.counters;
            assert_eq!(counters.packets_received.load(AtomicOrdering::Relaxed), 0);
            assert_eq!(counters.packets_dropped.load(AtomicOrdering::Relaxed), 1);
            assert_eq!(counters.packets_reflected.load(AtomicOrdering::Relaxed), 0);
            // A whole datagram is still answered.
            let whole = location_frame(v6, [2, 0, 0, 0, 0, 1], 2);
            handle_packet(&EthernetPacket::new(&whole).unwrap(), &config, &send);
            assert!(receive.try_recv().is_ok(), "v6={v6}");
        }
    }
    #[test]
    fn tunnel_udp_uses_innermost_addresses_for_checksum_and_session_identity() {
        let inner = packet(true);
        let mut outer = packet(false)[..20].to_vec();
        outer[9] = 41;
        let len = (20 + inner.len()) as u16;
        outer[2..4].copy_from_slice(&len.to_be_bytes());
        outer[10..12].fill(0);
        let sum = checksum(&outer);
        outer[10..12].copy_from_slice(&sum.to_be_bytes());
        outer.extend(inner);
        let meta = udp_meta(checked_udp(&outer, 4));
        assert_eq!(meta.src.ip(), "::1".parse::<IpAddr>().unwrap());
        assert_eq!(meta.dst_addr, "::2".parse::<IpAddr>().unwrap());
        assert_eq!(meta.captured.fixed_headers.len(), 2);
    }
}
