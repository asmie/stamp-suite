//! Draft ext-hdr-26 §3.1 endpoint and outgoing-hop policy.
#[cfg(target_os = "macos")]
pub(crate) mod macos_mtu;
#[cfg(any(windows, test))]
pub(crate) mod qwave;
#[cfg(target_os = "windows")]
pub(crate) mod windows_mtu;
#[cfg(any(test, target_os = "windows"))]
pub(crate) mod winsock_ecn;

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    num::NonZeroU16,
};

pub(crate) fn set_hops(socket: &UdpSocket) -> io::Result<()> {
    let sock = socket2::SockRef::from(socket);
    if socket.local_addr()?.is_ipv6() {
        sock.set_unicast_hops_v6(255)?;
        // Darwin's IPV6_UNICAST_HOPS also sets the TTL for IPv4-mapped
        // traffic. Its IPv6 socket option handler rejects IPPROTO_IP options.
        #[cfg(not(target_os = "macos"))]
        if !sock.only_v6()? {
            // IPv4-mapped traffic uses the IPv4 TTL even on this socket.
            sock.set_ttl_v4(255)?;
        }
        Ok(())
    } else {
        sock.set_ttl_v4(255)
    }
}

/// Binds `socket` to the named interface or VRF device: SO_BINDTODEVICE on
/// Linux, IP_BOUND_IF / IPV6_BOUND_IF on macOS.
pub(crate) fn bind_to_interface(socket: &UdpSocket, name: &str) -> io::Result<()> {
    let sock = socket2::SockRef::from(socket);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        sock.bind_device(Some(name.as_bytes()))
    }
    #[cfg(target_os = "macos")]
    {
        let index = nix::net::if_::if_nametoindex(name).map_err(io::Error::from)?;
        let index = std::num::NonZeroU32::new(index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such interface"))?;
        if socket.local_addr()?.is_ipv6() {
            sock.bind_device_by_index_v6(Some(index))
        } else {
            sock.bind_device_by_index_v4(Some(index))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (sock, name);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface binding is not supported on this platform",
        ))
    }
}

/// Apply the same numeric exclusions during configuration and at bind time.
/// Local reflector ports span addresses and families. Zero defers selection
/// until bind, where every generated candidate passes through this check.
pub(crate) fn check_sender_port(
    port: u16,
    remote: u16,
    local_reflectors: &[NonZeroU16],
) -> Result<(), &'static str> {
    let Some(port) = NonZeroU16::new(port) else {
        return Ok(());
    };
    if port.get() == remote {
        return Err(
            "sender local and remote ports must differ to distinguish reverse-direction probes",
        );
    }
    if local_reflectors.contains(&port) {
        return Err("sender source port conflicts with --local-reflector-port");
    }
    Ok(())
}

/// Binds a Session-Sender socket.
///
/// With local port 0, picks a random port from the Dynamic Ports range
/// (49152-65535) and tries up to 128 candidates. Skip the peer and all
/// provisioned local reflector ports before attempting a system call.
pub(crate) fn bind_sender(
    local: SocketAddr,
    remote: SocketAddr,
    local_reflectors: &[NonZeroU16],
) -> io::Result<UdpSocket> {
    bind_sender_with(
        local,
        remote,
        local_reflectors,
        || {
            let mut random = [0u8; 2];
            getrandom::fill(&mut random).map_err(io::Error::other)?;
            Ok(49152 + (u16::from_ne_bytes(random) & 0x3fff))
        },
        UdpSocket::bind,
        cfg!(windows),
    )
}

// Inject port selection and binding so platform error handling is deterministic
// in tests, without reserving host ports or changing kernel socket policy.
fn bind_sender_with<T>(
    mut local: SocketAddr,
    remote: SocketAddr,
    local_reflectors: &[NonZeroU16],
    mut next_port: impl FnMut() -> io::Result<u16>,
    mut bind: impl FnMut(SocketAddr) -> io::Result<T>,
    windows: bool,
) -> io::Result<T> {
    if local.port() != 0 {
        check_sender_port(local.port(), remote.port(), local_reflectors)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
        return bind(local);
    }
    let mut last_error = None;
    for _ in 0..128 {
        let port = next_port()?;
        if check_sender_port(port, remote.port(), local_reflectors).is_err() {
            continue;
        }
        local.set_port(port);
        match bind(local) {
            Ok(socket) => return Ok(socket),
            // Winsock can report a conflicting/exclusively held port as
            // WSAEACCES (10013), not just WSAEADDRINUSE. Only automatic port
            // selection may try a different candidate after that error.
            Err(e)
                if e.kind() == io::ErrorKind::AddrInUse
                    || (windows && e.raw_os_error() == Some(10013)) =>
            {
                last_error = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "no eligible dynamic STAMP port in 128 draws, check --local-reflector-port and --remote-port",
        )
    }))
}

/// Ancillary data for one `sendmsg`, built in place on the stack.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct ControlBuffer {
    /// `usize` elements keep every header `cmsghdr`-aligned.
    /// SO_MARK, TCLASS, IPV6_PKTINFO, HOPOPTS and DSTOPTS need
    /// 136 bytes on 64-bit Linux and 104 bytes on 32-bit Linux.
    pub(crate) words: [usize; if cfg!(target_pointer_width = "64") {
        17
    } else {
        26
    }],
    /// Bytes in use.
    pub(crate) used: usize,
}

#[cfg(target_os = "linux")]
impl ControlBuffer {
    pub(crate) fn append(&mut self, level: i32, kind: i32, bytes: &[u8]) {
        use nix::libc;
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(bytes.len() as _) } as usize;
        assert!(
            self.used + space <= std::mem::size_of_val(&self.words),
            "control buffer overflow"
        );
        // SAFETY: the assertion keeps the header and data inside `words`,
        // which starts zeroed, so padding stays zero. `used` is a multiple of
        // CMSG_ALIGN, so the header is aligned.
        unsafe {
            let header = self
                .words
                .as_mut_ptr()
                .cast::<u8>()
                .add(self.used)
                .cast::<libc::cmsghdr>();
            (*header).cmsg_level = level;
            (*header).cmsg_type = kind;
            (*header).cmsg_len = libc::CMSG_LEN(bytes.len() as _) as _;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), libc::CMSG_DATA(header), bytes.len());
        }
        self.used += space;
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn dual_stack_hop_policy_covers_ipv4_mapped_traffic() {
        let socket = UdpSocket::bind("[::]:0").unwrap();
        set_hops(&socket).unwrap();
        let sock = socket2::SockRef::from(&socket);
        assert_eq!(sock.unicast_hops_v6().unwrap(), 255);
        if !sock.only_v6().unwrap() {
            assert_eq!(sock.ttl_v4().unwrap(), 255);
        }
    }
}

#[cfg(test)]
mod bind_tests {
    use super::*;

    #[test]
    fn automatic_binding_skips_peer_denied_and_busy_ports_for_both_families() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let local: SocketAddr = address.parse().unwrap();
            let mut remote = local;
            remote.set_port(55000);
            let reserved = [49152, 65535].map(|p| NonZeroU16::new(p).unwrap());
            let mut ports = [49152, 55000, 55001, 55002, 65535, 55003].into_iter();
            let mut attempted = Vec::new();
            let bound = bind_sender_with(
                local,
                remote,
                &reserved,
                || Ok(ports.next().unwrap()),
                |candidate| {
                    attempted.push(candidate.port());
                    assert_eq!(candidate.ip(), local.ip());
                    match candidate.port() {
                        55001 => Err(io::Error::from_raw_os_error(10013)),
                        55002 => Err(io::Error::from(io::ErrorKind::AddrInUse)),
                        55003 => Ok(candidate),
                        _ => panic!("must not bind peer or local reflector ports"),
                    }
                },
                true,
            )
            .unwrap();
            assert_eq!(bound.port(), 55003);
            assert_eq!(attempted, [55001, 55002, 55003]);
        }
    }

    #[test]
    fn local_reflector_ports_never_reach_bind_even_without_config_validation() {
        let reserved = [NonZeroU16::new(55000).unwrap()];
        for address in ["127.0.0.2:55000", "[::1]:55000"] {
            let mut local: SocketAddr = address.parse().unwrap();
            let mut peer = local;
            peer.set_port(862);
            let error = bind_sender_with::<()>(
                local,
                peer,
                &reserved,
                || panic!("explicit port must not be randomized"),
                |_| panic!("conflicting port must not reach bind"),
                false,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("--local-reflector-port"));

            local.set_port(0);
            let mut draws = 0;
            let error = bind_sender_with::<()>(
                local,
                peer,
                &reserved,
                || {
                    draws += 1;
                    Ok(55000)
                },
                |_| panic!("excluded candidate must not reach bind"),
                false,
            )
            .unwrap_err();
            assert_eq!(draws, 128);
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            assert!(error.to_string().contains("--local-reflector-port"));
        }
    }

    #[test]
    fn explicit_port_error_is_returned_without_random_selection_or_retry() {
        for address in ["127.0.0.1:55001", "[::1]:55001"] {
            let local: SocketAddr = address.parse().unwrap();
            let mut remote = local;
            remote.set_port(55000);
            let mut attempts = 0;
            let error = bind_sender_with::<()>(
                local,
                remote,
                &[],
                || panic!("explicit port must not be randomized"),
                |candidate| {
                    assert_eq!(candidate, local);
                    attempts += 1;
                    Err(io::Error::from_raw_os_error(10013))
                },
                true,
            )
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(10013));
            assert_eq!(attempts, 1);
        }
    }

    #[test]
    fn other_errors_and_non_windows_access_denials_are_not_retried() {
        for (windows, code) in [(false, 10013), (true, 10049), (true, 10022)] {
            let mut attempts = 0;
            let error = bind_sender_with::<()>(
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:55000".parse().unwrap(),
                &[],
                || Ok(55001),
                |_| {
                    attempts += 1;
                    Err(io::Error::from_raw_os_error(code))
                },
                windows,
            )
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(code));
            assert_eq!(attempts, 1);
        }
    }

    #[test]
    fn retries_are_bounded_and_preserve_last_bind_error() {
        let mut attempts = 0;
        let error = bind_sender_with::<()>(
            "[::1]:0".parse().unwrap(),
            "[::1]:55000".parse().unwrap(),
            &[],
            || Ok(55001),
            |_| {
                attempts += 1;
                Err(io::Error::from_raw_os_error(10013))
            },
            true,
        )
        .unwrap_err();
        assert_eq!(attempts, 128);
        assert_eq!(error.raw_os_error(), Some(10013));
    }

    #[test]
    fn invalid_explicit_peer_port_and_randomness_failure_never_bind() {
        let peer: SocketAddr = "127.0.0.1:55000".parse().unwrap();
        let error = bind_sender_with::<()>(
            peer,
            peer,
            &[],
            || panic!("must reject matching explicit ports"),
            |_| panic!("must not bind"),
            true,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let error = bind_sender_with::<()>(
            "127.0.0.1:0".parse().unwrap(),
            peer,
            &[],
            || Err(io::Error::other("random source unavailable")),
            |_| panic!("must not bind"),
            true,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "random source unavailable");
    }
}
