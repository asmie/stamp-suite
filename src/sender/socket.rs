//! Sender socket options: egress IP options, attached IPv6 extension headers,
//! route MTU, and reply TOS reception.

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use super::*;

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(windows)]
pub(super) use crate::net_policy::qwave;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub(super) use crate::net_policy::winsock_ecn::{EcnMark as ProbeEcn, ReplyEcn};
#[cfg(target_os = "windows")]
pub(super) use windows::{egress_mtu, enable_mtu_discovery};

#[cfg(target_os = "macos")]
pub(super) use crate::net_policy::macos_mtu::{egress_mtu, enable_mtu_discovery};

/// Disable IPv4 UDP TX checksums only. Kernel receive validation is unchanged.
#[cfg(target_os = "linux")]
pub(super) fn enable_zero_udp_checksum(socket: &std::net::UdpSocket) -> std::io::Result<()> {
    use nix::libc;
    use std::os::fd::AsRawFd;

    if !socket.local_addr()?.is_ipv4() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "zero UDP checksum requires an IPv4 socket",
        ));
    }
    let enabled: libc::c_int = 1;
    // SAFETY: socket owns this open descriptor; enabled is aligned and live
    // throughout the call, and its exact size is supplied to the kernel.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            std::ptr::addr_of!(enabled).cast(),
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn enable_zero_udp_checksum(_socket: &std::net::UdpSocket) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "zero UDP checksum transmission is supported only on Linux",
    ))
}

/// Confirm the sticky marking before using it as a forward ECN baseline.
/// The kernel setting is local evidence only. A path can still remark packets.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(super) fn set_egress_tos(
    socket: &impl std::os::fd::AsFd,
    is_ipv6: bool,
    tos: u8,
) -> std::io::Result<()> {
    let sock = socket2::SockRef::from(socket);
    let tos = u32::from(tos);
    let observed = if is_ipv6 {
        sock.set_tclass_v6(tos)?;
        sock.tclass_v6()?
    } else {
        sock.set_tos_v4(tos)?;
        sock.tos_v4()?
    };
    if observed != tos {
        return Err(std::io::Error::other(format!(
            "requested TOS/Traffic Class 0x{tos:02x}, socket returned 0x{observed:02x}"
        )));
    }
    Ok(())
}

/// Attach `--attach-ext-hdr` buffers through IPV6_HOPOPTS/IPV6_DSTOPTS
/// (ext-hdr-26 §4.2). The kernel sets Next Header; other bytes pass unchanged.
/// Options apply to every probe. Attachment failure aborts startup.
/// Allow one HBH followed by one Destination Options header.
#[cfg(target_os = "linux")]
pub(super) fn apply_attach_ext_hdrs(
    fd: std::os::fd::RawFd,
    specs: &[crate::configuration::AttachExtHdrSpec],
) -> std::io::Result<()> {
    use nix::libc;

    use crate::configuration::AttachExtHdrKind;

    for spec in specs {
        let (opt, label) = match spec.kind {
            AttachExtHdrKind::HopByHop => (libc::IPV6_HOPOPTS, "Hop-by-Hop"),
            AttachExtHdrKind::DestOpts => (libc::IPV6_DSTOPTS, "Destination Options"),
        };
        // SAFETY: `fd` is an open IPv6 socket owned by the caller; the buffer
        // outlives the syscall and its length is passed explicitly. The kernel
        // validates the extension-header contents and rejects a malformed one.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                opt,
                spec.bytes.as_ptr().cast(),
                spec.bytes.len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        } else {
            log::info!(
                "Attached {label} IPv6 extension header ({} bytes) to egress packets \
                 (draft-ietf-ippm-stamp-ext-hdr-26 §4.2)",
                spec.bytes.len()
            );
        }
    }
    Ok(())
}

/// Returns the egress route/interface MTU for the (connected) sender socket via
/// `getsockopt(IP_MTU / IPV6_MTU)` on Linux, or `None` when the option is
/// unavailable. This reads the kernel's
/// cached route MTU for the connected peer; it does not probe the path.
#[cfg(target_os = "linux")]
pub(super) fn egress_mtu(socket: &UdpSocket) -> Option<u32> {
    use std::os::fd::AsRawFd;

    use nix::libc;

    let is_v6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
    let (level, name) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    let mut mtu: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `mtu` and `len` are live, aligned locals and `len` holds the
    // size of `mtu`, so the kernel's writes stay in bounds; `socket` owns the
    // open fd for the call's duration.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            std::ptr::addr_of_mut!(mtu).cast(),
            &mut len,
        )
    };
    (rc == 0 && mtu > 0).then_some(mtu as u32)
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub(super) fn egress_mtu(_socket: &UdpSocket) -> Option<u32> {
    None
}

/// Enables `IP_RECVTOS` / `IPV6_RECVTCLASS` for reverse-path CE detection
/// (draft-ietf-bpm-stamp-cos-ecn-00 §3.4).
///
/// Failure disables reverse-path feedback; validated CoS EC2 feedback still works.
/// See [`reply_ecn_from_cmsg`].
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(super) fn enable_reply_tos_reception(
    socket: &impl std::os::fd::AsFd,
    is_ipv6: bool,
) -> std::io::Result<()> {
    let sock = socket2::SockRef::from(socket);
    if is_ipv6 {
        sock.set_recv_tclass_v6(true)
    } else {
        sock.set_recv_tos_v4(true)
    }
}

/// Extracts reply ECN from `recvmsg` metadata. CE (0b11) indicates reverse-path
/// congestion (draft-ietf-bpm-stamp-cos-ecn-00 §3.4).
/// Requires [`enable_reply_tos_reception`] on the socket.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(super) fn reply_ecn_from_cmsg(cmsg: &nix::sys::socket::ControlMessageOwned) -> Option<u8> {
    use nix::sys::socket::ControlMessageOwned;
    match cmsg {
        ControlMessageOwned::Ipv4Tos(tos) => Some(tos & 0x03),
        ControlMessageOwned::Ipv6TClass(tclass) => u8::try_from(*tclass).ok().map(|tos| tos & 3),
        _ => None,
    }
}

/// Darwin reports TOS and TCLASS as untyped control messages.
#[cfg(target_os = "macos")]
pub(super) fn reply_ecn_from_cmsg(cmsg: &nix::sys::socket::ControlMessageOwned) -> Option<u8> {
    use nix::{libc, sys::socket::ControlMessageOwned};
    let ControlMessageOwned::Unknown(raw) = cmsg else {
        return None;
    };
    if !matches!(
        (raw.cmsg_header.cmsg_level, raw.cmsg_header.cmsg_type),
        (libc::IPPROTO_IP, libc::IP_RECVTOS) | (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    ) {
        return None;
    }
    let tos = match raw.data_bytes.as_slice() {
        [byte] => *byte,
        bytes => u8::try_from(i32::from_ne_bytes(bytes.try_into().ok()?)).ok()?,
    };
    Some(tos & 3)
}
