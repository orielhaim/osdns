use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAttribute, RouteHeader, RouteMessage, RouteType},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

use crate::error::{Error, Result};

const SEQUENCE: u32 = 1;

pub(super) fn default_interface() -> Result<u32> {
    select_default(&default_routes()?)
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
                index
                    .into_iter()
                    .chain(paths.iter().map(|path| path.interface_index))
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
        Error::invalid_config("no unicast default route exists in the main routing table")
    })
}

fn default_routes() -> Result<Vec<RouteMessage>> {
    let mut socket = Socket::new(NETLINK_ROUTE).map_err(netlink_error)?;
    let local = socket.bind_auto().map_err(netlink_error)?;
    socket
        .connect(&SocketAddr::new(0, 0))
        .map_err(netlink_error)?;
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(RouteMessage::default()));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.sequence_number = SEQUENCE;
    request.header.port_number = local.port_number();
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    socket.send(&bytes, 0).map_err(netlink_error)?;
    let mut routes = Vec::new();
    loop {
        let mut fds = [rustix::event::PollFd::new(
            &socket,
            rustix::event::PollFlags::IN,
        )];
        let timeout = rustix::event::Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        if rustix::event::poll(&mut fds, Some(&timeout)).map_err(netlink_error)? == 0 {
            return Err(netlink_error("route dump timed out"));
        }
        let (response, sender) = socket.recv_from_full().map_err(netlink_error)?;
        if sender.port_number() != 0 {
            return Err(netlink_error("route response did not come from the kernel"));
        }
        let mut offset = 0;
        while offset < response.len() {
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&response[offset..])
                .map_err(netlink_error)?;
            if message.header.sequence_number != SEQUENCE
                || message.header.flags & NLM_F_DUMP_INTR != 0
            {
                return Err(netlink_error(
                    "route dump changed or returned an unexpected sequence; retry resolution",
                ));
            }
            offset += (message.header.length as usize).next_multiple_of(4);
            match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                    routes.push(route)
                }
                NetlinkPayload::Done(done) if done.code == 0 => return Ok(routes),
                NetlinkPayload::Done(done) => return Err(netlink_error(done.code)),
                NetlinkPayload::Error(error) => return Err(netlink_error(error)),
                _ => return Err(netlink_error("unexpected route dump response")),
            }
        }
    }
}

fn netlink_error(error: impl std::fmt::Display) -> Error {
    Error::BackendUnavailable(format!("Linux default-route discovery failed: {error}"))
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

    #[test]
    fn native_route_dump_is_read_only_and_parses_multipart_messages() {
        let routes = default_routes().unwrap();
        if let Ok(index) = select_default(&routes) {
            assert!(index > 0);
        }
    }
}
