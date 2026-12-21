//! Inspect packet markings independently of the sender and reflector.
use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrStorage};
use std::{
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
};

pub fn receive_from(socket: &UdpSocket) -> (Vec<u8>, u8, SocketAddr) {
    let mut data = [0; 1024];
    let mut iov = [std::io::IoSliceMut::new(&mut data)];
    let mut control = nix::cmsg_space!(u8, i32);
    let message = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut control),
        MsgFlags::empty(),
    )
    .unwrap();
    assert!(!message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC));
    let tos = message
        .cmsgs()
        .unwrap()
        .find_map(|c| match c {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            ControlMessageOwned::Ipv4Tos(n) => Some(n),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            ControlMessageOwned::Ipv6TClass(n) => u8::try_from(n).ok(),
            #[cfg(target_os = "macos")]
            ControlMessageOwned::Unknown(raw) => {
                use nix::libc;
                match (raw.cmsg_header.cmsg_level, raw.cmsg_header.cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_RECVTOS)
                    | (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => match raw.data_bytes.as_slice() {
                        [byte] => Some(*byte),
                        bytes => u8::try_from(i32::from_ne_bytes(bytes.try_into().ok()?)).ok(),
                    },
                    _ => None,
                }
            }
            _ => None,
        })
        .expect("actual received IP TOS/Traffic Class metadata");
    let address = message.address.expect("UDP source address");
    let source = if let Some(ipv4) = address.as_sockaddr_in() {
        SocketAddr::from(*ipv4)
    } else {
        SocketAddr::from(*address.as_sockaddr_in6().expect("IPv6 source address"))
    };
    let length = message.bytes;
    (data[..length].to_vec(), tos, source)
}
