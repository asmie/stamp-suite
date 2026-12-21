//! One non-adaptive Windows QoS flow per connected sender socket.
//! ECN remains a separate Winsock control message on each probe.

use std::{io, sync::Arc};

#[cfg(windows)]
pub(crate) use native::{probe_flow, ProbeDscp};

trait Flow {
    fn set_dscp(&mut self, value: u32) -> io::Result<()>;
    fn priority(&self) -> io::Result<u32>;
}

/// Publish a flow to the schedules only after an exact readback. On any
/// error the owned handle removes the candidate flow before sending starts.
fn verified_flow<F: Flow>(mut flow: F, requested: u8) -> io::Result<Arc<F>> {
    let dscp = u32::from(requested);
    flow.set_dscp(dscp)?;
    let observed = flow.priority()?;
    if observed != dscp {
        return Err(io::Error::other(format!(
            "qWAVE reported DSCP {observed}, expected {dscp}"
        )));
    }
    Ok(Arc::new(flow))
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

    pub(crate) struct ProbeDscp {
        handle: HANDLE,
        id: u32,
        close: Close,
        set: Set,
        query: Query,
        _module: Module,
    }

    // SAFETY: these opaque process-wide handles have no thread affinity.
    // Setup is synchronous and exclusive. Once shared, the guard only keeps
    // the flow alive. The final owner closes it before unloading the module.
    unsafe impl Send for ProbeDscp {}
    unsafe impl Sync for ProbeDscp {}

    impl Drop for ProbeDscp {
        fn drop(&mut self) {
            // SAFETY: no pending operations. QOSCloseHandle removes every
            // flow for this handle, including one whose setup failed.
            if unsafe { (self.close)(self.handle) } == 0 {
                log::warn!("QOSCloseHandle failed: {}", io::Error::last_os_error());
            }
        }
    }

    impl ProbeDscp {
        fn open(socket: &UdpSocket) -> io::Result<Self> {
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
            // SAFETY: the connected socket supplies the destination. A zero
            // flow ID requests a new flow, with no network path experiments.
            let ok = unsafe {
                add(
                    handle,
                    socket.as_raw_socket() as _,
                    ptr::null(),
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

    impl Flow for ProbeDscp {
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

    pub(crate) async fn probe_flow(socket: Arc<UdpSocket>, dscp: u8) -> Option<Arc<ProbeDscp>> {
        // Service startup and synchronous QoS calls can block. Retain the
        // socket in the worker even if the opening future is cancelled.
        let result =
            tokio::task::spawn_blocking(move || verified_flow(ProbeDscp::open(&socket)?, dscp))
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
}
