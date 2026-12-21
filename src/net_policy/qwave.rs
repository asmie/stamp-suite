//! Verified non-adaptive Windows QoS flows. Probes share one connected
//! flow. Each reflector socket retains at most one addressed flow.
//! ECN remains a separate Winsock control message on each datagram.

use std::{io, net::SocketAddr, sync::Arc};

#[cfg(windows)]
pub(crate) use native::{probe_flow, DscpFlow, ReplyDscp};

trait Flow {
    fn set_dscp(&mut self, value: u32) -> io::Result<()>;
    fn priority(&self) -> io::Result<u32>;

    fn verify(&self, requested: u8) -> io::Result<()> {
        let observed = self.priority()?;
        if observed != u32::from(requested) {
            return Err(io::Error::other(format!(
                "qWAVE reported DSCP {observed}, expected {requested}"
            )));
        }
        Ok(())
    }
}

/// Publish a flow to the schedules only after an exact readback. On any
/// error the owned handle removes the candidate flow before sending starts.
fn verified_flow<F: Flow>(mut flow: F, requested: u8) -> io::Result<Arc<F>> {
    flow.set_dscp(u32::from(requested))?;
    flow.verify(requested)?;
    Ok(Arc::new(flow))
}

trait AddressedFlow: Flow {
    fn close(&mut self) -> io::Result<()>;
}

/// None for the marking means that setup or teardown failed. A subsequent
/// send must retry teardown before it can rely on any marking, even the OS
/// default. Never send on a socket with an uncertain leftover flow.
struct Active<F> {
    target: SocketAddr,
    dscp: Option<u8>,
    flow: F,
}

struct ReplySlot<F>(Option<Active<F>>);

impl<F: AddressedFlow> ReplySlot<F> {
    fn clear(&mut self) -> io::Result<()> {
        if let Some(active) = &mut self.0 {
            active.dscp = None;
            active.flow.close()?;
            self.0 = None;
        }
        Ok(())
    }

    /// True means the requested value was verified. False permits a policy
    /// fallback. A cleanup error forbids sending even an ordinary datagram.
    fn prepare(
        &mut self,
        target: SocketAddr,
        requested: Option<u8>,
        open: impl FnOnce() -> io::Result<F>,
    ) -> io::Result<bool> {
        let Some(dscp) = requested else {
            self.clear()?;
            return Ok(false);
        };
        if self
            .0
            .as_ref()
            .is_some_and(|active| active.target != target || active.dscp.is_none())
        {
            self.clear()?;
        }
        let active = match &mut self.0 {
            Some(active) => active,
            None => {
                let flow = match open() {
                    Ok(flow) => flow,
                    Err(error) => {
                        log::debug!("Cannot open qWAVE reply flow to {target}: {error}");
                        return Ok(false);
                    }
                };
                self.0.insert(Active {
                    target,
                    dscp: None,
                    flow,
                })
            }
        };
        // Reuse the flow and skip a redundant setter on bursts, but check
        // live priority before each copy in case Windows revoked the flow.
        let result = if active.dscp == Some(dscp) {
            Ok(())
        } else {
            active.flow.set_dscp(u32::from(dscp))
        }
        .and_then(|()| active.flow.verify(dscp));
        if let Err(error) = result {
            log::debug!("Cannot confirm reply DSCP {dscp} to {target}: {error}");
            self.clear()?;
            return Ok(false);
        }
        active.dscp = Some(dscp);
        Ok(true)
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::{ffi::c_void, mem::size_of, os::windows::io::AsRawSocket, ptr};
    use tokio::net::UdpSocket;
    use windows_sys::{
        core::{w, BOOL},
        Win32::{
            Foundation::{FreeLibrary, FARPROC, HANDLE, HMODULE},
            NetworkManagement::QoS::{
                QOSQueryPacketPriority, QOSSetOutgoingDSCPValue, QOSTrafficTypeBestEffort,
                QOS_NON_ADAPTIVE_FLOW, QOS_PACKET_PRIORITY, QOS_VERSION,
            },
            Networking::WinSock::{SOCKADDR, SOCKET},
            System::{
                LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
                IO::OVERLAPPED,
            },
        },
    };

    // qwave.dll is optional. Do not make loading the executable depend on it.
    struct Module(HMODULE);

    impl Drop for Module {
        fn drop(&mut self) {
            // SAFETY: this is the one reference acquired by LoadLibraryExW.
            unsafe { FreeLibrary(self.0) };
        }
    }

    type Create = unsafe extern "system" fn(*const QOS_VERSION, *mut HANDLE) -> BOOL;
    type Close = unsafe extern "system" fn(HANDLE) -> BOOL;
    type Add =
        unsafe extern "system" fn(HANDLE, SOCKET, *const SOCKADDR, i32, u32, *mut u32) -> BOOL;
    type Set = unsafe extern "system" fn(
        HANDLE,
        u32,
        i32,
        u32,
        *const c_void,
        u32,
        *mut OVERLAPPED,
    ) -> BOOL;
    type Query = unsafe extern "system" fn(
        HANDLE,
        u32,
        i32,
        *mut u32,
        *mut c_void,
        u32,
        *mut OVERLAPPED,
    ) -> BOOL;

    // Match each symbol to the windows-sys signature at compile time without
    // calling through the import table. Resolve only from the system DLL.
    macro_rules! resolve {
        ($module:ident, $symbol:ident, $ty:ty) => {{
            const _: $ty = windows_sys::Win32::NetworkManagement::QoS::$symbol;
            let name = concat!(stringify!($symbol), "\0");
            // SAFETY: the module is live and name is a NUL-terminated export.
            let proc = unsafe { GetProcAddress($module.0, name.as_ptr()) };
            if proc.is_none() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the export name and checked signature refer to the
            // same function. The flow retains the module through close.
            unsafe { std::mem::transmute::<FARPROC, $ty>(proc) }
        }};
    }

    pub(crate) struct DscpFlow {
        handle: HANDLE,
        id: u32,
        close: Close,
        set: Set,
        query: Query,
        _module: Module,
    }

    // SAFETY: these opaque process-wide handles have no thread affinity.
    // Setup and updates require exclusive access. Only immutable sender
    // guards are shared. The final owner closes before unloading the module.
    unsafe impl Send for DscpFlow {}
    unsafe impl Sync for DscpFlow {}

    impl AddressedFlow for DscpFlow {
        fn close(&mut self) -> io::Result<()> {
            if !self.handle.is_null() {
                // SAFETY: no pending operations. QOSCloseHandle removes every
                // flow for this handle, including one whose setup failed.
                if unsafe { (self.close)(self.handle) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                self.handle = ptr::null_mut();
            }
            Ok(())
        }
    }

    impl Drop for DscpFlow {
        fn drop(&mut self) {
            if let Err(error) = self.close() {
                log::warn!("QOSCloseHandle failed: {error}");
            }
        }
    }

    impl DscpFlow {
        fn open(socket: &impl AsRawSocket, target: Option<SocketAddr>) -> io::Result<Self> {
            // SAFETY: static UTF-16 name, no file handle, System32 only.
            let module = unsafe {
                LoadLibraryExW(
                    w!("qwave.dll"),
                    ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if module.is_null() {
                return Err(io::Error::last_os_error());
            }
            let module = Module(module);
            let create = resolve!(module, QOSCreateHandle, Create);
            let close = resolve!(module, QOSCloseHandle, Close);
            let add = resolve!(module, QOSAddSocketToFlow, Add);
            let set = resolve!(module, QOSSetFlow, Set);
            let query = resolve!(module, QOSQueryFlow, Query);
            let version = QOS_VERSION {
                MajorVersion: 1,
                MinorVersion: 0,
            };
            let mut handle = ptr::null_mut();
            // SAFETY: both buffers are live for this synchronous call.
            if unsafe { create(&version, &mut handle) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut flow = Self {
                handle,
                id: 0,
                close,
                set,
                query,
                _module: module,
            };
            let addr = target.map(socket2::SockAddr::from);
            // SAFETY: an unconnected socket supplies a live sockaddr for
            // the synchronous call. Connected probes use the socket peer.
            // Zero requests a new flow without network path experiments.
            let ok = unsafe {
                add(
                    handle,
                    socket.as_raw_socket() as _,
                    addr.as_ref().map_or(ptr::null(), |a| a.as_ptr().cast()),
                    QOSTrafficTypeBestEffort,
                    QOS_NON_ADAPTIVE_FLOW,
                    &mut flow.id,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(flow)
        }
    }

    impl Flow for DscpFlow {
        fn set_dscp(&mut self, value: u32) -> io::Result<()> {
            // SAFETY: the operation takes one unshifted DWORD. Null OVERLAPPED
            // selects synchronous completion while the input is live.
            let ok = unsafe {
                (self.set)(
                    self.handle,
                    self.id,
                    QOSSetOutgoingDSCPValue,
                    size_of::<u32>() as u32,
                    ptr::from_ref(&value).cast(),
                    0,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn priority(&self) -> io::Result<u32> {
            let mut priority = QOS_PACKET_PRIORITY::default();
            let mut bytes = size_of::<QOS_PACKET_PRIORITY>() as u32;
            // SAFETY: the matching output structure and byte count live
            // through the synchronous query on the same handle and flow.
            let ok = unsafe {
                (self.query)(
                    self.handle,
                    self.id,
                    QOSQueryPacketPriority,
                    &mut bytes,
                    ptr::from_mut(&mut priority).cast(),
                    0,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if bytes as usize != size_of::<QOS_PACKET_PRIORITY>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid qWAVE priority size",
                ));
            }
            Ok(priority.ConformantDSCPValue)
        }
    }

    /// Owned by the socket's single blocking transmit worker.
    pub(crate) struct ReplyDscp<'a> {
        socket: &'a std::net::UdpSocket,
        slot: ReplySlot<DscpFlow>,
    }

    impl<'a> ReplyDscp<'a> {
        pub(crate) fn new(socket: &'a std::net::UdpSocket) -> Self {
            Self {
                socket,
                slot: ReplySlot(None),
            }
        }

        pub(crate) fn prepare(&mut self, target: SocketAddr, dscp: Option<u8>) -> io::Result<bool> {
            self.slot
                .prepare(target, dscp, || DscpFlow::open(self.socket, Some(target)))
        }
    }

    pub(crate) async fn probe_flow(socket: Arc<UdpSocket>, dscp: u8) -> Option<Arc<DscpFlow>> {
        // Service startup and synchronous QoS calls can block. Retain the
        // socket in the worker even if the opening future is cancelled.
        let result = tokio::task::spawn_blocking(move || {
            verified_flow(DscpFlow::open(socket.as_ref(), None)?, dscp)
        })
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
        match result {
            Ok(flow) => {
                log::info!("qWAVE confirmed probe DSCP {dscp}");
                Some(flow)
            }
            Err(error) => {
                log::warn!("Cannot confirm probe DSCP {dscp} with qWAVE ({error}). Using system DSCP policy. DSCP1 still requests the reply marking");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Candidate<'a> {
        events: &'a Mutex<Vec<&'static str>>,
        expected: u32,
        denied: bool,
        observed: io::Result<u32>,
    }

    impl Flow for Candidate<'_> {
        fn set_dscp(&mut self, value: u32) -> io::Result<()> {
            assert_eq!(value, self.expected, "DSCP must be an unshifted DWORD");
            self.events.lock().unwrap().push("set");
            if self.denied {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }

        fn priority(&self) -> io::Result<u32> {
            self.events.lock().unwrap().push("query");
            self.observed.as_ref().copied().map_err(|e| e.kind().into())
        }
    }

    impl Drop for Candidate<'_> {
        fn drop(&mut self) {
            self.events.lock().unwrap().push("close");
        }
    }

    #[test]
    fn qwave_keeps_one_verified_flow_until_the_last_schedule_exits() {
        for dscp in 1..=63 {
            let events = Mutex::default();
            let candidate = Candidate {
                events: &events,
                expected: u32::from(dscp),
                denied: false,
                observed: Ok(u32::from(dscp)),
            };
            let first = verified_flow(candidate, dscp).unwrap();
            let second = Arc::clone(&first);
            drop(first);
            assert_eq!(*events.lock().unwrap(), ["set", "query"]);
            drop(second);
            assert_eq!(*events.lock().unwrap(), ["set", "query", "close"]);
        }
    }

    #[test]
    fn qwave_discards_denied_unreadable_or_remarked_flows_before_fallback() {
        for (denied, observed) in [
            (true, Ok(46)),
            (false, Err(io::ErrorKind::Unsupported.into())),
            (false, Ok(0)),
            (false, Ok(34)),
            (false, Ok(46 + 256)),
        ] {
            let events = Mutex::default();
            let candidate = Candidate {
                events: &events,
                expected: 46,
                denied,
                observed,
            };
            assert!(verified_flow(candidate, 46).is_err());
            if denied {
                assert_eq!(*events.lock().unwrap(), ["set", "close"]);
            } else {
                assert_eq!(*events.lock().unwrap(), ["set", "query", "close"]);
            }
        }
    }

    #[derive(Default)]
    struct MockFlow {
        priority: u32,
        sets: usize,
        refuse_close: bool,
    }

    impl Flow for MockFlow {
        fn set_dscp(&mut self, value: u32) -> io::Result<()> {
            self.sets += 1;
            self.priority = value;
            Ok(())
        }

        fn priority(&self) -> io::Result<u32> {
            Ok(self.priority)
        }
    }

    impl AddressedFlow for MockFlow {
        fn close(&mut self) -> io::Result<()> {
            if self.refuse_close {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
    }

    #[test]
    fn qwave_reply_reuses_only_verified_flows_for_the_same_peer() {
        let mut slot = ReplySlot(None);
        let mut peer: SocketAddr = "[2001:db8::1]:4000".parse().unwrap();
        let open = || Ok(MockFlow::default());
        assert!(slot.prepare(peer, Some(46), open).unwrap());
        for dscp in [46, 46, 0] {
            assert!(slot
                .prepare(peer, Some(dscp), || panic!("reopened flow"))
                .unwrap());
        }
        let flow = &mut slot.0.as_mut().unwrap().flow;
        assert_eq!((flow.sets, flow.priority), (2, 0));
        flow.priority = 12;
        assert!(!slot.prepare(peer, Some(0), open).unwrap());
        assert!(slot.0.is_none(), "readback mismatch must detach the flow");

        assert!(slot.prepare(peer, Some(10), open).unwrap());
        peer.set_port(4001);
        assert!(!slot
            .prepare(peer, Some(10), || Err(io::ErrorKind::Unsupported.into()))
            .unwrap());
        assert!(slot.0.is_none());
        assert!(slot.prepare(peer, Some(10), open).unwrap());
        assert!(!slot
            .prepare(peer, None, || panic!("ordinary traffic"))
            .unwrap());
        assert!(slot.0.is_none());
    }

    #[test]
    fn qwave_reply_blocks_all_sends_until_uncertain_flow_is_removed() {
        let peer = "192.0.2.1:4000".parse().unwrap();
        let mut slot = ReplySlot(None);
        assert!(slot
            .prepare(peer, Some(46), || Ok(MockFlow::default()))
            .unwrap());
        let flow = &mut slot.0.as_mut().unwrap().flow;
        flow.refuse_close = true;
        flow.priority = 0;
        for request in [Some(46), None, Some(0), Some(46)] {
            assert!(slot
                .prepare(peer, request, || panic!("stale flow"))
                .is_err());
        }
        slot.0.as_mut().unwrap().flow.refuse_close = false;
        assert!(slot
            .prepare(peer, Some(46), || Ok(MockFlow::default()))
            .unwrap());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a Windows QoS-capable route and permission to set DSCP"]
    fn qwave_confirms_addressed_reply_flows_on_an_unconnected_socket() {
        let ip: std::net::IpAddr = std::env::var("STAMP_QWAVE_PEER")
            .expect("set STAMP_QWAVE_PEER to a lab IP")
            .parse()
            .unwrap();
        assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast());
        let socket =
            std::net::UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
        let mut flow = ReplyDscp::new(&socket);
        for port in [4000, 4001] {
            let peer = SocketAddr::new(ip, port);
            for mark in [46, 46, 10, 0] {
                assert!(flow.prepare(peer, Some(mark)).unwrap());
            }
        }
        assert!(!flow.prepare(SocketAddr::new(ip, 4001), None).unwrap());
    }
}
