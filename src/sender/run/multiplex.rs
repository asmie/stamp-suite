//! One connected UDP reader per peer. Only the selected sender run can
//! authenticate a reply and match it against its own pending probes.

use super::*;
use crate::{tlv::TlvSpan, StartupError};
use std::collections::{HashMap, HashSet};
use tokio::sync::mpsc;

/// Run numeric RFC 9534 micro-sessions on one UDP port pair and SSID.
///
/// Supply one remote address and leave both single-session ID options unset.
/// Each member has a distinct nonzero sender ID and either a configured
/// reflector ID or zero for learning. Each member has its own schedule,
/// count, timeouts, pending limits and statistics. Members share the
/// optional `destination_pps` budget and Type 12 completion wait,
/// including retries. Snapshots follow the input order.
///
/// This does not select or verify physical links. Kernel RX timestamping
/// follows the configuration. TX uses the userspace timestamp because the
/// kernel TX counter is shared by the socket.
pub async fn run_micro_sessions(
    conf: &Configuration,
    members: &[MicroSessionIdTlv],
    output: &crate::stats::StatsOutput,
    observers: SenderObservers,
    shutdown: CancellationToken,
) -> Result<Vec<StatsSnapshot>, StartupError> {
    validate_group(conf, members)?;
    let members = members.iter().cloned().map(|ids| Member {
        ids,
        #[cfg(target_os = "linux")]
        egress: None,
    });
    run_members(conf, members, output, observers, shutdown, None).await
}

struct Member {
    ids: MicroSessionIdTlv,
    #[cfg(target_os = "linux")]
    egress: Option<crate::lag::Egress>,
}

#[cfg(target_os = "linux")]
pub(in crate::sender) async fn run_lag(
    conf: &Configuration,
    path: &std::path::Path,
    output: &crate::stats::StatsOutput,
    observers: SenderObservers,
    shutdown: CancellationToken,
    updates: Option<tokio::sync::watch::Receiver<HmacKey>>,
) -> Result<Vec<StatsSnapshot>, StartupError> {
    let key = crate::session_identity::SessionKey {
        client: conf.local_socket_addr(),
        local: conf.remote_socket_addr(),
        ssid: conf.ssid.unwrap_or(0),
        sender_micro_session_id: None,
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| StartupError::io(format!("Cannot read {}", path.display()), e))?;
    let (bond, bindings) = crate::lag::Egress::bind(&text, key)
        .map_err(|e| StartupError::config(format!("{}: {e}", path.display())))?;
    if conf.interface.as_ref().is_some_and(|name| *name != bond) {
        return Err(StartupError::config(format!(
            "--interface must match inventory bond {bond}"
        )));
    }
    let mut group = conf.clone();
    group.interface = Some(bond);
    group.lag_members = None;
    let members = bindings.into_iter().map(|(id, egress)| Member {
        ids: MicroSessionIdTlv::new(id, 0),
        egress: Some(egress),
    });
    run_members(&group, members, output, observers, shutdown, updates).await
}

async fn run_members(
    conf: &Configuration,
    members: impl ExactSizeIterator<Item = Member>,
    output: &crate::stats::StatsOutput,
    observers: SenderObservers,
    shutdown: CancellationToken,
    mut updates: Option<tokio::sync::watch::Receiver<HmacKey>>,
) -> Result<Vec<StatsSnapshot>, StartupError> {
    let mode = setup::send_mode(conf, updates.as_mut())?;
    let transport = Transport::open(conf, true).await?;
    let mut routes = HashMap::with_capacity(members.len());
    let mut runs = Vec::with_capacity(members.len());
    for member in members {
        let id = member.ids.sender_micro_session_id;
        let peer = member.ids.reflector_micro_session_id;
        let mut session = conf.clone();
        session.micro_session_id = Some(id);
        session.reflector_member_link_id = (peer != 0).then_some(peer);
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        routes.insert(
            id,
            Route {
                tx,
                #[cfg(target_os = "linux")]
                ingress: member.egress.as_ref().map(|member| member.ingress.clone()),
            },
        );
        let mut run = SenderRun::from_transport(
            Arc::new(session),
            observers.clone(),
            shutdown.clone(),
            updates.clone(),
            mode.clone(),
            transport.clone(),
            Some(rx),
        )
        .await?;
        #[cfg(target_os = "linux")]
        {
            run.egress = member.egress;
        }
        run.set_label(format!("{}#{}", conf.remote_ip(), id));
        runs.push(run);
    }

    #[cfg(target_os = "linux")]
    let want_mark = routes.values().any(|route| route.ingress.is_some());
    #[cfg(not(target_os = "linux"))]
    let want_mark = false;
    #[cfg(target_os = "linux")]
    if want_mark {
        crate::lag::enable_receive_marks(transport.socket.as_ref())
            .map_err(|e| StartupError::io("Cannot enable SO_RCVMARK for LAG replies", e))?;
    }

    // No detached reader. Finishing the last run cancels the receive,
    // and a fatal socket error drops the group's JoinSet.
    let base = if matches!(mode, SendMode::Auth { .. }) {
        AUTH_BASE_SIZE
    } else {
        UNAUTH_BASE_SIZE
    };
    let mut data = vec![0; MAX_UDP_PAYLOAD];
    let mut control = control_buffer(conf);
    let options = ReceiveOptions {
        want_mark,
        ..transport.receive
    };
    let group = run_group(runs, output);
    tokio::pin!(group);
    loop {
        let result = tokio::select! {
            result = &mut group => return result,
            result = recv_datagram(
                &transport.socket, &mut data, &mut control, options, conf.clock_source,
            ) => result,
        };
        match result {
            Ok(packet) => {
                dispatch(
                    &routes,
                    &data[..packet.len],
                    base,
                    packet,
                    conf.clock_source,
                    &observers,
                )?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || is_icmp_feedback(&e) => {
                continue
            }
            Err(e) => return Err(StartupError::io("Cannot receive micro-session replies", e)),
        }
    }
}

fn validate_group(conf: &Configuration, members: &[MicroSessionIdTlv]) -> Result<(), StartupError> {
    if conf.is_reflector || conf.remote_addr.len() != 1 || members.is_empty() {
        return Err(StartupError::config(
            "micro-sessions require a sender with one remote address and at least one member",
        ));
    }
    if conf.lag_members.is_some()
        || conf.micro_session_id.is_some()
        || conf.reflector_member_link_id.is_some()
    {
        return Err(StartupError::config(
            "set micro-session IDs on the group members only",
        ));
    }
    let mut ids = HashSet::with_capacity(members.len());
    for member in members {
        let id = member.sender_micro_session_id;
        if id == 0 || !ids.insert(id) {
            return Err(StartupError::config(format!(
                "zero or duplicate sender micro-session ID {id}"
            )));
        }
    }
    conf.validate().map_err(StartupError::config)
}

// Bounded independently so one slow member cannot block reads for the others.
const QUEUE_DEPTH: usize = 64;

pub(super) struct Reply {
    pub(super) data: Vec<u8>,
    pub(super) arrival: Arrival,
}

struct Route {
    tx: mpsc::Sender<Reply>,
    #[cfg(target_os = "linux")]
    ingress: Option<crate::lag::Ingress>,
}

fn dispatch(
    routes: &HashMap<u16, Route>,
    data: &[u8],
    base: usize,
    mut packet: Datagram,
    clock: ClockFormat,
    observers: &SenderObservers,
) -> Result<(), StartupError> {
    let arrival = packet.arrival(clock);
    let Some(route) = sender_id(data, base).and_then(|id| routes.get(&id)) else {
        observers.reply_rejected();
        return Ok(());
    };
    // A reply on the wrong member cannot consume queue capacity, learn a
    // reflector ID or affect pending probes, even if its HMAC is valid.
    #[cfg(target_os = "linux")]
    if let Some(ingress) = &route.ingress {
        if !ingress
            .accepts(packet.mark.value())
            .map_err(StartupError::config)?
        {
            observers.reply_rejected();
            return Ok(());
        }
    }
    // Reserve before allocating. Never wait for capacity in the socket reader.
    match route.tx.try_reserve() {
        Ok(slot) => {
            slot.send(Reply {
                data: data.to_vec(),
                arrival,
            });
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            observers.reply_rejected();
            crate::warn_throttled!("Micro-session reply queue full");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {} // already drained
    }
    Ok(())
}

// An untrusted routing hint only. The selected run still checks flags, HMAC,
// SSID, echoed T1 and both IDs before accepting or learning anything.
fn sender_id(data: &[u8], mut offset: usize) -> Option<u16> {
    let mut id = None;
    while offset < data.len() {
        let span = TlvSpan::at(data, offset)?;
        if span.tlv_type == TlvType::MicroSessionId {
            if id.is_some() || !span.flags.processed() {
                return None;
            }
            id = Some(
                MicroSessionIdTlv::decode_value(&data[span.value()])
                    .ok()?
                    .sender_micro_session_id,
            );
        }
        offset = span.end();
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_complete_processed_id_can_route_a_reply() {
        let wire = [0, 11, 0, 4, 0x12, 0x34, 0, 9];
        for len in 0..wire.len() {
            assert_eq!(sender_id(&wire[..len], 0), None);
        }
        let mut packet = vec![0; AUTH_BASE_SIZE];
        packet.extend_from_slice(&[0, 1, 0, 4, 0, 11, 0, 4]); // embedded header
        packet.extend_from_slice(&wire);
        assert_eq!(sender_id(&packet, AUTH_BASE_SIZE), Some(0x1234));
        packet.extend_from_slice(&wire);
        assert_eq!(sender_id(&packet, AUTH_BASE_SIZE), None);
        for flags in [0x80, 0x40, 0x20] {
            let mut flagged = wire;
            flagged[0] = flags;
            assert_eq!(sender_id(&flagged, 0), None);
        }
    }

    #[test]
    fn a_full_queue_cannot_block_a_different_member() {
        let (first, mut a) = mpsc::channel(1);
        let (second, mut b) = mpsc::channel(1);
        let numeric = |tx| Route {
            tx,
            #[cfg(target_os = "linux")]
            ingress: None,
        };
        let routes = HashMap::from([(1, numeric(first)), (2, numeric(second))]);
        let observers = SenderObservers::new();
        for (id, t4) in [(1, 1), (1, 2), (2, 3)] {
            let packet = Datagram {
                t4: Some(t4),
                ecn: Some(3),
                ..Default::default()
            };
            dispatch(
                &routes,
                &[0, 11, 0, 4, 0, id, 0, 9],
                0,
                packet,
                ClockFormat::NTP,
                &observers,
            )
            .unwrap();
        }
        assert_eq!(a.try_recv().unwrap().arrival.t4, 1);
        let reply = b.try_recv().unwrap();
        assert_eq!((reply.arrival.t4, reply.arrival.ecn), (3, Some(3)));
        assert_eq!(reply.data[5], 2);
    }
}
