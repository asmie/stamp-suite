//! IPv6 extension record boundaries shared by capture and Type 13 reflection.

pub(crate) const HOP_BY_HOP: u8 = 0;
pub(crate) const ROUTING: u8 = 43;
pub(crate) const FRAGMENT: u8 = 44;
pub(crate) const DESTINATION_OPTS: u8 = 60;

/// Hop-by-Hop, Destination Options and Routing use the same Hdr Ext Len.
/// These are the only records supplied by Linux UDP ancillary data.
pub(crate) fn take_options(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = (usize::from(*bytes.get(1)?) + 1) * 8;
    bytes.split_at_checked(len)
}

/// The preceding header identifies the record. Stop before real fragments,
/// unsupported protocols (including AH and ESP), and truncated records.
pub(crate) fn take_record(kind: u8, bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    match kind {
        HOP_BY_HOP | ROUTING | DESTINATION_OPTS => take_options(bytes),
        FRAGMENT => {
            // RFC 8200 §4.5. Byte 1 and bits 1–2 of byte 3 are reserved.
            // Only atomic fragments (zero offset and M flag) can be reflected.
            let (record, rest) = bytes.split_at_checked(8)?;
            (record[2] == 0 && record[3] & 0xf9 == 0).then_some((record, rest))
        }
        _ => None,
    }
}

/// Room for Hop-by-Hop, Routing and both Destination Options positions.
/// Each record spans at most 2048 octets plus the aligned cmsghdr.
pub(crate) const CMSG_SPACE: usize = 4 * (2048 + 16);

#[cfg(target_os = "linux")]
use nix::libc;

#[cfg(target_os = "linux")]
pub(crate) fn ancillary_kind(raw: &nix::sys::socket::UnknownCmsg) -> Option<u8> {
    let header = &raw.cmsg_header;
    match (header.cmsg_level, header.cmsg_type) {
        (libc::IPPROTO_IPV6, libc::IPV6_HOPOPTS) => Some(HOP_BY_HOP),
        (libc::IPPROTO_IPV6, libc::IPV6_DSTOPTS) => Some(DESTINATION_OPTS),
        (libc::IPPROTO_IPV6, libc::IPV6_RTHDR) => Some(ROUTING),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn enable_capture(socket: &impl std::os::fd::AsRawFd) -> bool {
    enable_ipv6_options(|option| {
        let enable: libc::c_int = 1;
        // SAFETY: socket and the aligned integer live through setsockopt.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                option,
                std::ptr::addr_of!(enable).cast(),
                std::mem::size_of_val(&enable) as libc::socklen_t,
            )
        };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    })
}

/// Type 13 pairs selectors in wire order. A missing option could shift all
/// subsequent matches, so ignore even enabled options if any setup step fails.
#[cfg(target_os = "linux")]
pub(crate) fn enable_ipv6_options(
    mut enable: impl FnMut(libc::c_int) -> std::io::Result<()>,
) -> bool {
    for (option, name) in [
        (libc::IPV6_RECVHOPOPTS, "IPV6_RECVHOPOPTS"),
        (libc::IPV6_RECVDSTOPTS, "IPV6_RECVDSTOPTS"),
        (libc::IPV6_RECVRTHDR, "IPV6_RECVRTHDR"),
    ] {
        if let Err(err) = enable(option) {
            log::warn!(
                "Failed to set {name}: {err} (IPv6 extension capture disabled on this socket)"
            );
            return false;
        }
    }
    true
}
