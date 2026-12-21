//! Connected UDP reverse-path ECN. The sender requests just one Winsock
//! control message, IP_ECN or IPV6_ECN, carrying a native INT.

use std::mem::{offset_of, size_of};

/// WSACMSGHDR followed by one INT. The record length excludes tail padding,
/// while the buffer size includes it (WSA_CMSG_LEN vs WSA_CMSG_SPACE).
#[repr(C)]
#[derive(Default)]
struct Control {
    len: usize,
    level: i32,
    kind: i32,
    value: i32,
}

impl Control {
    const LEN: usize = offset_of!(Self, value) + size_of::<i32>();

    fn decode(&self, bytes: usize, truncated: bool, expected: (i32, i32)) -> Option<u8> {
        if truncated
            || !(Self::LEN..=size_of::<Self>()).contains(&bytes)
            || self.len != Self::LEN
            || (self.level, self.kind) != expected
            || !(0..=3).contains(&self.value)
        {
            return None;
        }
        Some(self.value as u8)
    }
}

#[cfg(target_os = "windows")]
pub(in crate::sender) use native::ReplyEcn;

#[cfg(target_os = "windows")]
mod native {
    use super::*;
    use std::{io, mem::size_of_val, net::IpAddr, os::windows::io::AsRawSocket, ptr};
    use tokio::net::UdpSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, WSAIoctl, CMSGHDR, IPPROTO_IP, IPPROTO_IPV6, IPV6_ECN,
        IPV6_RECVECN, IP_ECN, IP_RECVECN, LPFN_WSARECVMSG, MSG_CTRUNC, MSG_TRUNC,
        SIO_GET_EXTENSION_FUNCTION_POINTER, WSABUF, WSAEMSGSIZE, WSAID_WSARECVMSG, WSAMSG,
    };

    const _: () = {
        assert!(offset_of!(Control, value) == size_of::<CMSGHDR>());
        assert!(offset_of!(Control, level) == offset_of!(CMSGHDR, cmsg_level));
        assert!(offset_of!(Control, kind) == offset_of!(CMSGHDR, cmsg_type));
    };

    fn last_error() -> io::Error {
        // SAFETY: read the calling thread's Winsock error immediately after failure.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    /// The extension function belongs to the provider of this transport's socket.
    #[derive(Clone, Copy)]
    pub(in crate::sender) struct ReplyEcn {
        recv_msg: LPFN_WSARECVMSG,
        expected: (i32, i32),
    }

    impl ReplyEcn {
        pub(in crate::sender) fn enable(socket: &UdpSocket, peer: IpAddr) -> io::Result<Self> {
            let handle = socket.as_raw_socket() as _;
            let mut recv_msg: LPFN_WSARECVMSG = None;
            let mut bytes = 0;
            let id = WSAID_WSARECVMSG;
            // SAFETY: the extension GUID selects the exact function pointer type
            // below. All buffers live until this synchronous ioctl returns.
            let result = unsafe {
                WSAIoctl(
                    handle,
                    SIO_GET_EXTENSION_FUNCTION_POINTER,
                    ptr::from_ref(&id).cast(),
                    size_of_val(&id) as u32,
                    ptr::from_mut(&mut recv_msg).cast(),
                    size_of_val(&recv_msg) as u32,
                    &mut bytes,
                    ptr::null_mut(),
                    None,
                )
            };
            if result != 0 {
                return Err(last_error());
            }
            if bytes as usize != size_of_val(&recv_msg) || recv_msg.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "missing WSARecvMsg",
                ));
            }

            // The socket is connected. Only the peer's wire family can reply.
            let (level, option, kind) = if peer.to_canonical().is_ipv6() {
                (IPPROTO_IPV6, IPV6_RECVECN, IPV6_ECN)
            } else {
                (IPPROTO_IP, IP_RECVECN, IP_ECN)
            };
            let on = 1u32;
            // SAFETY: socket owns the live handle and the option takes one DWORD.
            if unsafe {
                setsockopt(
                    handle,
                    level,
                    option,
                    ptr::from_ref(&on).cast(),
                    size_of_val(&on) as i32,
                )
            } != 0
            {
                return Err(last_error());
            }
            Ok(Self {
                recv_msg,
                expected: (level, kind),
            })
        }

        pub(in crate::sender) fn recv(
            self,
            socket: &UdpSocket,
            buf: &mut [u8],
        ) -> io::Result<(usize, Option<u8>)> {
            let recv = self.recv_msg.expect("provider verified at socket setup");
            let mut data = WSABUF {
                len: buf
                    .len()
                    .try_into()
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
                buf: buf.as_mut_ptr(),
            };
            let mut control = Control::default();
            let mut msg = WSAMSG {
                lpBuffers: &mut data,
                dwBufferCount: 1,
                Control: WSABUF {
                    len: size_of::<Control>() as u32,
                    buf: ptr::from_mut(&mut control).cast(),
                },
                ..Default::default()
            };
            let mut bytes = 0;
            // SAFETY: the connected socket and both exclusive buffers remain
            // live for the synchronous call. No overlapped operation is started.
            if unsafe {
                recv(
                    socket.as_raw_socket() as _,
                    &mut msg,
                    &mut bytes,
                    ptr::null_mut(),
                    None,
                )
            } != 0
            {
                return Err(last_error());
            }
            if msg.dwFlags & MSG_TRUNC != 0 || bytes as usize > buf.len() {
                return Err(io::Error::from_raw_os_error(WSAEMSGSIZE));
            }
            let ecn = control.decode(
                msg.Control.len as usize,
                msg.dwFlags & MSG_CTRUNC != 0,
                self.expected,
            );
            Ok((bytes as usize, ecn))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winsock_ecn_accepts_only_complete_matching_codepoints() {
        for level in [0, 41] {
            let expected = (level, 50);
            let mut msg = Control {
                len: Control::LEN,
                level,
                kind: 50,
                value: 0,
            };
            for value in 0..=3 {
                msg.value = value;
                for bytes in [Control::LEN, size_of::<Control>()] {
                    assert_eq!(msg.decode(bytes, false, expected), Some(value as u8));
                }
            }
            // Even a previous CE value must not survive missing or bad metadata.
            for bytes in [0, Control::LEN - 1, size_of::<Control>() + 1] {
                assert_eq!(msg.decode(bytes, false, expected), None);
            }
            assert_eq!(msg.decode(Control::LEN, true, expected), None);
            assert_eq!(msg.decode(Control::LEN, false, (41 - level, 50)), None);
            assert_eq!(msg.decode(Control::LEN, false, (level, 51)), None);
            for len in [0, Control::LEN - 1, Control::LEN + 1, usize::MAX] {
                msg.len = len;
                assert_eq!(msg.decode(Control::LEN, false, expected), None);
            }
            msg.len = Control::LEN;
            for value in [-1, 4, 7, 255, i32::MAX] {
                msg.value = value;
                assert_eq!(msg.decode(Control::LEN, false, expected), None);
            }
        }
    }
}
