//! A dump is a candidate, not a snapshot until its final DONE has been
//! checked. Subscribe on the same socket before either request so a route or
//! interface change between the two dumps invalidates the entire candidate.
use std::io;
use std::time::{Duration, Instant};

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ExtendedAckAttribute, NLM_F_DUMP, NLM_F_DUMP_INTR,
    NLM_F_MULTIPART, NLM_F_REQUEST, NetlinkBuffer, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Message,
    link::{LinkAttribute, LinkFlags, LinkMessage},
    route::{RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteNextHopFlags, RouteType},
};
use netlink_sys::{Socket, SocketAddr};
use rustix::event::{PollFd, PollFlags, poll};

use crate::{DnsScope, Error, InterfaceInfo, InterfaceSelector, Result};

const GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_ROUTE) as u32;
const LINKS: u32 = 1;
const ROUTES: u32 = 2;

#[derive(Debug, thiserror::Error)]
enum DumpError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("could not encode request: {0}")]
    Encode(#[from] EncodeError),
    #[error("invalid kernel response: {0}")]
    Decode(#[from] DecodeError),
    #[error("kernel rejected dump ({code}): {detail}")]
    Kernel { code: i32, detail: String },
    #[error("{0}")]
    Interrupted(&'static str),
}

fn kernel_error(code: i32, ack: &[ExtendedAckAttribute]) -> DumpError {
    use std::fmt::Write;
    let mut detail = io::Error::from_raw_os_error(code.saturating_abs()).to_string();
    for attr in ack {
        match attr {
            ExtendedAckAttribute::Msg(message) => {
                let _ = write!(detail, " ({message})");
            }
            ExtendedAckAttribute::Offset(offset) => {
                let _ = write!(detail, " at request byte {offset}");
            }
            ExtendedAckAttribute::MissingType(kind) => {
                let _ = write!(detail, " missing attribute {kind}");
            }
            ExtendedAckAttribute::MissingNest(offset) => {
                let _ = write!(detail, " in nest at {offset}");
            }
            _ => {}
        }
    }
    DumpError::Kernel { code, detail }
}

type DumpResult<T> = std::result::Result<T, DumpError>;

fn socket() -> io::Result<Socket> {
    let socket = Socket::new(libc::NETLINK_ROUTE)?;
    socket.set_nonblocking(true)?;
    // Older kernels can lack EXT_ACK. Failing to enlarge the receive buffer
    // does not change correctness: ENOBUFS is never suppressed.
    let _ = socket.set_ext_ack(true);
    let _ = socket.set_rx_buf_sz(1024 * 1024);
    socket.bind(&SocketAddr::new(0, GROUPS))?;
    socket.connect(&SocketAddr::new(0, 0))?;
    Ok(socket)
}

/// Validate lengths before touching a header, and borrow each payload from
/// the datagram. Only a final message may omit alignment padding.
fn frames(
    mut bytes: &[u8],
    mut visit: impl FnMut(&NetlinkBuffer<&[u8]>) -> DumpResult<()>,
) -> DumpResult<()> {
    if bytes.is_empty() {
        return Err(DumpError::Interrupted("empty datagram"));
    }
    while !bytes.is_empty() {
        let frame = NetlinkBuffer::new(bytes)?;
        let length = frame.length() as usize;
        if frame.flags() & NLM_F_DUMP_INTR != 0 {
            return Err(DumpError::Interrupted("kernel interrupted dump"));
        }
        visit(&frame)?;
        if bytes.len() == length {
            break;
        }
        bytes = bytes
            .get(length.next_multiple_of(4)..)
            .ok_or(DumpError::Interrupted("partial padding"))?;
    }
    Ok(())
}

#[derive(Default)]
struct Snapshot {
    links: Vec<InterfaceInfo>,
    routes: Vec<RouteMessage>,
}

impl Snapshot {
    fn consume(&mut self, bytes: &[u8], sequence: u32, port: u32) -> DumpResult<bool> {
        let mut done = false;
        frames(bytes, |frame| {
            if done || frame.sequence_number() != sequence || frame.port_number() != port {
                return Err(DumpError::Interrupted(
                    "topology changed or wrong dump sequence",
                ));
            }
            if frame.message_type() == libc::RTM_NEWROUTE && sequence == ROUTES {
                if frame.flags() & NLM_F_MULTIPART == 0 {
                    return Err(DumpError::Interrupted("route outside multipart dump"));
                }
                let header = RouteHeader::parse(frame.payload())?;
                if header.destination_prefix_length != 0
                    || header.source_prefix_length != 0
                    || header.kind != RouteType::Unicast
                {
                    return Ok(()); // No allocation for the ordinary (non-default) routes.
                }
            }
            let message = NetlinkMessage::<Message>::parse_buffer(frame)?;
            match message.payload {
                NetlinkPayload::InnerMessage(body) if frame.flags() & NLM_F_MULTIPART != 0 => {
                    match body {
                        Message::NewLink(link) if sequence == LINKS => {
                            let name = link
                                .attributes
                                .into_iter()
                                .find_map(|attr| match attr {
                                    LinkAttribute::IfName(name) => Some(name),
                                    _ => None,
                                })
                                .ok_or(DumpError::Interrupted("link missing IFLA_IFNAME"))?;
                            if link.header.index == 0 || name.is_empty() {
                                return Err(DumpError::Interrupted("invalid link identity"));
                            }
                            self.links.push(InterfaceInfo {
                                index: link.header.index,
                                name: name.into(),
                                friendly_name: None,
                                guid: None,
                                is_up: link
                                    .header
                                    .flags
                                    .contains(LinkFlags::Up | LinkFlags::Running),
                            });
                        }
                        Message::NewRoute(route) if sequence == ROUTES => self.routes.push(route),
                        _ => return Err(DumpError::Interrupted("wrong dump family")),
                    }
                }
                NetlinkPayload::Done(end) => {
                    if let Some(code) = end.code
                        && code != 0
                    {
                        return Err(kernel_error(code, &end.extended_ack));
                    }
                    done = true;
                }
                NetlinkPayload::Error(error) if !error.is_ack() => {
                    return Err(kernel_error(error.code, &error.extended_ack));
                }
                NetlinkPayload::Noop | NetlinkPayload::Error(_) => {} // A success ACK is not DONE.
                NetlinkPayload::Overrun(_) => {
                    return Err(DumpError::Interrupted("kernel receive overrun"));
                }
                _ => return Err(DumpError::Interrupted("unexpected dump payload")),
            }
            Ok(())
        })?;
        Ok(done)
    }

    fn datagram(
        &mut self,
        bytes: &[u8],
        sender: &SocketAddr,
        sequence: u32,
        port: u32,
    ) -> DumpResult<bool> {
        if sender.port_number() != 0 || sender.multicast_groups() != 0 {
            return Err(DumpError::Interrupted(
                "unexpected sender or concurrent link change",
            ));
        }
        self.consume(bytes, sequence, port)
    }

    fn dump(&mut self, socket: &Socket, request: Message, sequence: u32) -> DumpResult<()> {
        let port = socket.local_addr()?.port_number();
        let header = NetlinkHeader::new(NLM_F_REQUEST | NLM_F_DUMP, sequence, port);
        let request = NetlinkMessage::new(header, request.into());
        let mut bytes = Vec::new();
        request.emit(&mut bytes)?;
        if socket.send(&bytes, 0)? != bytes.len() {
            return Err(DumpError::Interrupted("short send"));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DumpError::Interrupted("dump deadline expired"));
            }
            let mut fds = [PollFd::new(socket, PollFlags::IN)];
            let timeout = rustix::event::Timespec {
                tv_sec: remaining.as_secs() as i64,
                tv_nsec: remaining.subsec_nanos().into(),
            };
            match poll(&mut fds, Some(&timeout)) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(io::Error::from(e).into()),
                Ok(0) => return Err(DumpError::Interrupted("dump timed out")),
                Ok(_) => {}
            }
            let (datagram, sender) = socket.recv_from_full()?;
            if self.datagram(&datagram, &sender, sequence, port)? {
                return Ok(());
            }
        }
    }
}

fn attempt(include_routes: bool) -> DumpResult<Snapshot> {
    let socket = socket()?;
    let mut result = Snapshot::default();
    result.dump(&socket, Message::GetLink(LinkMessage::default()), LINKS)?;
    if include_routes {
        result.dump(&socket, Message::GetRoute(RouteMessage::default()), ROUTES)?;
    }
    result.links.sort_unstable_by_key(|l| l.index);
    if result
        .links
        .windows(2)
        .any(|pair| pair[0].index == pair[1].index)
    {
        return Err(DumpError::Interrupted("duplicate link in kernel dump"));
    }
    if include_routes
        && let Ok(index) = select_default(&result.routes)
        && result
            .links
            .binary_search_by_key(&index, |link| link.index)
            .is_err()
    {
        return Err(DumpError::Interrupted(
            "default route refers to a missing link",
        ));
    }
    let mut fds = [PollFd::new(&socket, PollFlags::IN)];
    if poll(&mut fds, Some(&rustix::event::Timespec::default())).map_err(io::Error::from)? != 0 {
        return Err(DumpError::Interrupted(
            "topology changed while collecting snapshot",
        ));
    }
    Ok(result)
}

fn snapshot(include_routes: bool) -> Result<Snapshot> {
    retry_dump(|| attempt(include_routes))
}

fn retry_dump(mut attempt: impl FnMut() -> DumpResult<Snapshot>) -> Result<Snapshot> {
    // Retry from a fresh socket. An interrupted multipart stream may still
    // have queued fragments and must never be appended to the next dump.
    for retry in 0..3 {
        match attempt() {
            Ok(snapshot) => return Ok(snapshot),
            Err(error) => {
                let transient = match &error {
                    DumpError::Interrupted(_) | DumpError::Decode(_) => true,
                    DumpError::Io(e) => matches!(
                        e.raw_os_error(),
                        Some(libc::ENOBUFS | libc::EINTR | libc::EAGAIN)
                    ),
                    DumpError::Kernel { code, .. } => matches!(
                        code.saturating_abs(),
                        libc::EINTR | libc::ENOBUFS | libc::EAGAIN
                    ),
                    DumpError::Encode(_) => false,
                };
                if !transient || retry == 2 {
                    return Err(Error::BackendUnavailable(format!(
                        "Linux topology discovery failed: {error}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(10 << retry));
            }
        }
    }
    unreachable!()
}

pub(crate) fn list_interfaces() -> Result<Vec<InterfaceInfo>> {
    Ok(snapshot(false)?.links)
}

pub(crate) fn link_resource(
    scope: &DnsScope,
    backend: crate::BackendKind,
) -> Result<crate::ResourceId> {
    let DnsScope::Interface(selector) = scope else {
        return Err(Error::unsupported(
            backend,
            "this DNS service manages links individually",
        ));
    };
    let snapshot = snapshot(matches!(selector, InterfaceSelector::Default))?;
    let link = match selector {
        InterfaceSelector::Default => {
            let index = select_default(&snapshot.routes)?;
            snapshot.links.iter().find(|l| l.index == index && l.is_up)
        }
        InterfaceSelector::Name(name) => snapshot.links.iter().find(|l| &l.name == name),
        InterfaceSelector::Index(index) => snapshot.links.iter().find(|l| &l.index == index),
    }
    .ok_or_else(|| Error::invalid_config(format!("no usable link for {selector:?}")))?;
    super::link::resource(link.index)
}

/// The Netlink socket is registered on the same reactor as the D-Bus
/// subscription. Dropping the registration closes the OwnedFd exactly once.
pub(super) struct Monitor(zruntime::AsyncIo<Socket, zruntime::Shared>);

impl Monitor {
    pub(super) fn open() -> io::Result<Self> {
        Ok(Self(zruntime::AsyncIo::new_nonblocking(
            &zruntime::SharedRuntime::current()?,
            socket()?,
        )?))
    }

    pub(super) async fn changed(&self) -> io::Result<Vec<(u32, bool)>> {
        let (bytes, sender) = self.0.read_with(Socket::recv_from_full).await?;
        if sender.port_number() != 0 {
            return Err(io::Error::other("non-kernel topology event"));
        }
        notifications(&bytes).map_err(io::Error::other)
    }
}

/// Return a complete batch or invalidate the subscription. An overrun or
/// malformed frame after a valid deletion must not publish a partial delta.
fn notifications(bytes: &[u8]) -> DumpResult<Vec<(u32, bool)>> {
    let mut links = Vec::new();
    frames(bytes, |frame| {
        let NetlinkPayload::InnerMessage(message) =
            NetlinkMessage::<Message>::parse_buffer(frame)?.payload
        else {
            return Err(DumpError::Interrupted("lost topology notification"));
        };
        match message {
            Message::NewLink(link) if link.header.index > 0 => {
                links.push((link.header.index, true))
            }
            Message::DelLink(link) if link.header.index > 0 => {
                links.push((link.header.index, false))
            }
            Message::NewRoute(_)
            | Message::DelRoute(_)
            | Message::NewAddress(_)
            | Message::DelAddress(_) => {}
            _ => return Err(DumpError::Interrupted("unexpected topology notification")),
        }
        Ok(())
    })?;
    Ok(links)
}

#[cfg(feature = "test-util")]
pub(crate) fn parse_datagram(bytes: &[u8]) {
    let _ = notifications(bytes);
    if let Ok(frame) = NetlinkBuffer::new(bytes) {
        let mut candidate = Snapshot::default();
        let _ = candidate.consume(bytes, frame.sequence_number(), frame.port_number());
        let _ = select_default(&candidate.routes);
    }
}

fn select_default(routes: &[RouteMessage]) -> Result<u32> {
    let mut interface = None;
    let mut ambiguous = false;
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let defaults = routes.iter().filter(|route| {
            let header = &route.header;
            header.address_family == family
                && header.destination_prefix_length == 0
                && header.source_prefix_length == 0
                && !header
                    .flags
                    .intersects(RouteFlags::Dead | RouteFlags::LinkDown | RouteFlags::Cloned)
                && header.tos == 0
                && header.kind == RouteType::Unicast
                && route
                    .attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        RouteAttribute::Table(table) => Some(*table),
                        _ => None,
                    })
                    .unwrap_or(u32::from(header.table))
                    == u32::from(RouteHeader::RT_TABLE_MAIN)
        });
        let routes_with_metrics = defaults.map(|route| {
            let metric = route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Priority(metric) => Some(*metric),
                    _ => None,
                })
                .unwrap_or_default();
            (route, metric)
        });
        let Some(best) = routes_with_metrics.clone().map(|(_, metric)| metric).min() else {
            continue;
        };
        for (route, _) in routes_with_metrics.filter(|(_, metric)| *metric == best) {
            let mut found = false;
            for index in route.attributes.iter().flat_map(|attribute| {
                let (index, paths) = match attribute {
                    RouteAttribute::Oif(index) => (Some(*index), &[][..]),
                    RouteAttribute::MultiPath(paths) => (None, paths.as_slice()),
                    _ => (None, &[][..]),
                };
                index.into_iter().chain(
                    paths
                        .iter()
                        .filter(|p| {
                            !p.flags
                                .intersects(RouteNextHopFlags::Dead | RouteNextHopFlags::LinkDown)
                        })
                        .map(|path| path.interface_index),
                )
            }) {
                if index == 0 {
                    return Err(Error::invalid_config(
                        "default route has no unambiguous output interface; select an interface explicitly",
                    ));
                }
                found = true;
                ambiguous |= *interface.get_or_insert(index) != index;
            }
            if !found {
                return Err(Error::invalid_config(
                    "default route has no unambiguous output interface; select an interface explicitly",
                ));
            }
        }
    }
    if ambiguous {
        return Err(Error::invalid_config(
            "main-table default routes select multiple interfaces; select an interface explicitly",
        ));
    }
    interface.ok_or_else(|| {
        Error::BackendUnavailable(
            "no unicast default route exists in the main routing table".into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn route(
        index: u32,
        metric: u32,
        family: AddressFamily,
        table: u8,
        prefix: u8,
    ) -> RouteMessage {
        let mut route = RouteMessage::default();
        route.header.address_family = family;
        route.header.table = table;
        route.header.kind = RouteType::Unicast;
        route.header.destination_prefix_length = prefix;
        route.attributes = vec![RouteAttribute::Oif(index), RouteAttribute::Priority(metric)];
        route
    }

    #[rstest]
    #[case(vec![])]
    #[case(vec![(2, 100, false, 254, 0)], 2)]
    #[case(vec![(2, 100, false, 254, 0), (3, 200, false, 254, 0)], 2)]
    #[case(vec![(2, 100, false, 254, 0), (3, 100, false, 254, 0)])]
    #[case(vec![(2, 100, false, 254, 0), (3, 100, true, 254, 0)])]
    #[case(vec![(2, 100, false, 254, 0), (2, 100, true, 254, 0)], 2)]
    #[case(vec![(3, 1, false, 254, 1), (2, 100, false, 254, 0)], 2)]
    #[case(vec![(3, 1, false, 100, 0), (2, 100, false, 254, 0)], 2)]
    fn main_table_default_selection(
        #[case] specs: Vec<(u32, u32, bool, u8, u8)>,
        #[case(opt)] expected: Option<u32>,
    ) {
        let routes: Vec<_> = specs
            .into_iter()
            .map(|(index, metric, v6, table, prefix)| {
                route(
                    index,
                    metric,
                    if v6 {
                        AddressFamily::Inet6
                    } else {
                        AddressFamily::Inet
                    },
                    table,
                    prefix,
                )
            })
            .collect();
        assert_eq!(select_default(&routes).ok(), expected);
    }

    #[rstest]
    #[case::empty(&[], 2)]
    #[case::same_interface(&[2, 2], 2)]
    #[case::different_interfaces(&[2, 3])]
    #[case::unresolved_interface(&[0])]
    fn multipath_default(#[case] indices: &[u32], #[case(opt)] expected: Option<u32>) {
        let mut route = route(2, 100, AddressFamily::Inet, RouteHeader::RT_TABLE_MAIN, 0);
        let next_hops = indices
            .iter()
            .map(|&index| {
                let mut hop = netlink_packet_route::route::RouteNextHop::default();
                hop.interface_index = index;
                hop
            })
            .collect();
        route.attributes.push(RouteAttribute::MultiPath(next_hops));
        assert_eq!(select_default(&[route]).ok(), expected);
    }

    fn frame(payload: NetlinkPayload<Message>, flags: u16) -> Vec<u8> {
        let message = NetlinkMessage::new(NetlinkHeader::new(flags, ROUTES, 42), payload);
        let mut bytes = Vec::new();
        message.emit(&mut bytes).unwrap();
        bytes
    }

    fn done() -> Vec<u8> {
        frame(
            NetlinkPayload::Done(netlink_packet_core::DoneMessage::empty()),
            0,
        )
    }

    #[test]
    fn multipart_requires_an_uninterrupted_matching_kernel_terminator() {
        let mut snapshot = Snapshot::default();
        let end = done();
        assert!(snapshot.consume(&end, ROUTES, 42).unwrap());
        assert!(snapshot.consume(&end, LINKS, 42).is_err());
        assert!(snapshot.consume(&end, ROUTES, 7).is_err());
        for source in [SocketAddr::new(12, 0), SocketAddr::new(0, 1)] {
            assert!(snapshot.datagram(&end, &source, ROUTES, 42).is_err());
        }
        assert!(
            snapshot
                .consume(&[end.as_slice(), &end].concat(), ROUTES, 42)
                .is_err()
        );
        for truncated in 0..end.len() {
            assert!(snapshot.consume(&end[..truncated], ROUTES, 42).is_err());
        }
        let ack = netlink_packet_core::ErrorMessage::new(0, Vec::new(), Vec::new());
        assert!(
            !snapshot
                .consume(&frame(NetlinkPayload::Error(ack), 0), ROUTES, 42)
                .unwrap()
        );
        for bad in [
            frame(NetlinkPayload::Overrun(vec![]), 0),
            frame(
                NetlinkPayload::Done(netlink_packet_core::DoneMessage::new(0)),
                NLM_F_DUMP_INTR,
            ),
            frame(
                Message::NewRoute(route(2, 1, AddressFamily::Inet, 254, 24)).into(),
                0,
            ),
        ] {
            assert!(snapshot.consume(&bad, ROUTES, 42).is_err());
        }
    }

    #[test]
    fn notification_batches_reject_partial_or_lost_changes() {
        let mut link = LinkMessage::default();
        assert!(notifications(&frame(Message::NewLink(link.clone()).into(), 0)).is_err());
        link.header.index = 3;
        let mut bytes = frame(Message::DelLink(link.clone()).into(), 0);
        link.header.index = 4;
        bytes.extend(frame(Message::NewLink(link).into(), 0));
        assert_eq!(notifications(&bytes).unwrap(), [(3, false), (4, true)]);
        let valid = bytes.len();
        bytes.extend(frame(NetlinkPayload::Overrun(Vec::new()), 0));
        assert!(notifications(&bytes).is_err());
        assert!(notifications(&bytes[..valid - 1]).is_err());
    }

    #[test]
    fn failed_done_reports_kernel_message_and_attribute_offset() {
        let end = netlink_packet_core::DoneMessage::with_extended_ack(
            -libc::EINVAL,
            vec![
                ExtendedAckAttribute::Msg("rejected request".into()),
                ExtendedAckAttribute::Offset(24),
            ],
        );
        let error = Snapshot::default()
            .consume(&frame(NetlinkPayload::Done(end), 0), ROUTES, 42)
            .unwrap_err();
        assert!(matches!(error, DumpError::Kernel { code, ref detail }
            if code == -libc::EINVAL && detail.contains("rejected request") && detail.contains("byte 24")));
    }

    #[test]
    fn interrupted_and_overrun_dumps_are_discarded_in_full_before_retry() {
        let mut attempts = 0;
        let final_snapshot = retry_dump(|| {
            attempts += 1;
            let mut candidate = Snapshot::default();
            let data = Message::NewRoute(route(attempts, 1, AddressFamily::Inet, 254, 0));
            assert!(!candidate.consume(&frame(data.into(), NLM_F_MULTIPART), ROUTES, 42)?);
            match attempts {
                1 => {
                    candidate.consume(&frame(NetlinkPayload::Noop, NLM_F_DUMP_INTR), ROUTES, 42)?;
                }
                2 => return Err(io::Error::from_raw_os_error(libc::ENOBUFS).into()),
                _ => {
                    assert!(candidate.consume(&done(), ROUTES, 42)?);
                }
            }
            Ok(candidate)
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(final_snapshot.routes.len(), 1);
        assert_eq!(select_default(&final_snapshot.routes).unwrap(), 3);

        let mut failures = 0;
        assert!(
            retry_dump(|| {
                failures += 1;
                Err(kernel_error(-libc::EPERM, &[]))
            })
            .is_err()
        );
        assert_eq!(failures, 1);
    }

    #[test]
    fn unreachable_low_metric_route_does_not_hide_a_live_default() {
        let mut down = route(3, 1, AddressFamily::Inet, 254, 0);
        down.header.flags = RouteFlags::LinkDown;
        let up = route(4, 2, AddressFamily::Inet, 254, 0);
        assert_eq!(select_default(&[down, up]).unwrap(), 4);
    }

    #[test]
    fn native_route_dump_is_read_only_and_parses_multipart_messages() {
        let routes = snapshot(true).unwrap().routes;
        if let Ok(index) = select_default(&routes) {
            assert!(index > 0);
        }
    }
}
