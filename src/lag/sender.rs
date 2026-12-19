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
    pub(crate) ingress: Ingress,
    control: ControlBuffer,
}

/// Shared between the socket reader and the run that transmits on this link.
#[derive(Clone)]
pub(crate) struct Ingress {
    links: Arc<Mutex<Links>>,
    index: u32,
    mark: u32,
}

impl Ingress {
    pub(crate) fn accepts(&self, mark: Option<u32>) -> Result<bool, String> {
        if mark != Some(self.mark) {
            return Ok(false);
        }
        let mut links = self.links.lock().map_err(|_| "link monitor unavailable")?;
        links.refresh()?;
        // A temporary outage suspends admission. The send path retains its
        // bounded retry policy, and a stale binding never becomes ready.
        Ok(links.ready(self.index).is_ok())
    }
}

/// SO_RCVMARK reports the locally assigned skb mark as an SO_MARK cmsg.
pub(crate) fn enable_receive_marks(socket: &UdpSocket) -> io::Result<()> {
    let enable: libc::c_int = 1;
    // SAFETY: the live socket and aligned integer outlive setsockopt.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVMARK,
            std::ptr::addr_of!(enable).cast(),
            size_of_val(&enable) as _,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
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
        links.verify_ingress(&redirects)?;
        let bond = links.bond_name().to_owned();
        let mut members = Vec::with_capacity(map.by_id.len());
        let shared = Arc::new(Mutex::new(links));
        {
            let links = shared.lock().map_err(|_| "link monitor unavailable")?;
            for (id, index) in map.by_id {
                let name = links.ready(index)?;
                let tx = redirects
                    .get(&index)
                    .ok_or_else(|| format!("missing fw egress redirect on {bond} to {name}"))?;
                let mut control = ControlBuffer::default();
                control.append(libc::SOL_SOCKET, libc::SO_MARK, &tx.to_ne_bytes());
                let ingress = Ingress {
                    links: Arc::clone(&shared),
                    index,
                    mark: links.ingress_mark(index)?,
                };
                members.push((id.get(), Self { ingress, control }));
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
                    .ingress
                    .links
                    .lock()
                    .map_err(|_| io::Error::other("link monitor unavailable"))?;
                links
                    .refresh()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                links.ready(self.ingress.index).map_err(io::Error::other)?;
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
