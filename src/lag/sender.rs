//! A member binding for the lifetime of a single connected sender socket.
use super::{Inventory, Links, SessionKey};
use crate::net_policy::ControlBuffer;
use nix::libc;
use std::{
    io,
    os::fd::AsRawFd,
    sync::{Arc, Mutex},
};
use tokio::net::UdpSocket;

pub(crate) struct Egress {
    links: Arc<Mutex<Links>>,
    index: u32,
    control: ControlBuffer,
}

impl Egress {
    /// Resolve every ID and redirect before opening the measurement socket.
    pub(crate) fn bind(text: &str, key: SessionKey) -> Result<(String, Vec<(u16, Self)>), String> {
        let Inventory {
            mut links,
            mut sessions,
        } = Inventory::open(text, true)?;
        let map = sessions
            .remove(&key)
            .ok_or_else(|| format!("no LAG session for {key}"))?;
        let redirects = links.redirects()?;
        links.refresh()?;
        let bond = links.bond_name().to_owned();
        let mut members = Vec::with_capacity(map.by_id.len());
        let shared = Arc::new(Mutex::new(links));
        {
            let links = shared.lock().map_err(|_| "link monitor unavailable")?;
            for (id, index) in map.by_id {
                let name = links.ready(index)?;
                let mark = redirects
                    .get(&index)
                    .ok_or_else(|| format!("missing fw egress redirect on {bond} to {name}"))?;
                let mut control = ControlBuffer::default();
                control.append(libc::SOL_SOCKET, libc::SO_MARK, &mark.to_ne_bytes());
                members.push((
                    id.get(),
                    Self {
                        links: Arc::clone(&shared),
                        index,
                        control,
                    },
                ));
            }
        }
        members.sort_unstable_by_key(|(id, _)| *id);
        Ok((bond, members))
    }

    pub(crate) async fn send<T>(
        &self,
        socket: &UdpSocket,
        data: &mut [u8],
        mut stamp: impl FnMut(&mut [u8]) -> T,
    ) -> io::Result<(usize, T)> {
        socket
            .async_io(tokio::io::Interest::WRITABLE, || {
                // Recheck on every attempt, including a retry after EAGAIN.
                // No lock spans an await. Never retry as an unmarked send.
                let mut links = self
                    .links
                    .lock()
                    .map_err(|_| io::Error::other("link monitor unavailable"))?;
                links
                    .refresh()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                links.ready(self.index).map_err(io::Error::other)?;
                let timestamp = stamp(data);
                let mut iov = libc::iovec {
                    iov_base: data.as_mut_ptr().cast(),
                    iov_len: data.len(),
                };
                // SAFETY: zero is a valid empty msghdr for a connected socket.
                // sendmsg reads the aligned control data and the single borrowed
                // payload synchronously. All buffers and the socket outlive it.
                let sent = unsafe {
                    let mut msg: libc::msghdr = std::mem::zeroed();
                    msg.msg_iov = &mut iov;
                    msg.msg_iovlen = 1;
                    msg.msg_control = self.control.words.as_ptr().cast_mut().cast();
                    msg.msg_controllen = self.control.used as _;
                    libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT)
                };
                if sent < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok((sent as usize, timestamp))
                }
            })
            .await
    }
}
