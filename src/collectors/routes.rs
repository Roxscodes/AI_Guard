use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub prefix_len: u8,
    pub next_hop: String,
    pub interface_index: u32,
    pub interface_luid: u64,
    pub metric: u32,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RouteChange {
    Added { route: RouteEntry },
    Removed { route: RouteEntry },
}

pub struct RouteWatcher {
    known: HashSet<RouteEntry>,
}

impl RouteWatcher {
    pub fn new() -> Self {
        Self {
            known: HashSet::new(),
        }
    }

    pub fn poll_initial(&mut self) -> Vec<RouteEntry> {
        let routes = enumerate_routes();
        self.known = routes.iter().cloned().collect();
        routes
    }

    pub fn poll(&mut self) -> Vec<RouteChange> {
        let current_vec = enumerate_routes();
        let current: HashSet<RouteEntry> = current_vec.into_iter().collect();
        let mut changes = Vec::new();

        for route in current.difference(&self.known) {
            changes.push(RouteChange::Added {
                route: route.clone(),
            });
        }
        for route in self.known.difference(&current) {
            changes.push(RouteChange::Removed {
                route: route.clone(),
            });
        }

        self.known = current;
        changes
    }

    #[allow(dead_code)]
    pub fn current_routes(&self) -> Vec<RouteEntry> {
        self.known.iter().cloned().collect()
    }
}

pub fn enumerate_routes() -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    unsafe {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        let status = GetIpForwardTable2(AF_UNSPEC, &mut table_ptr);
        if status != NO_ERROR || table_ptr.is_null() {
            return routes;
        }

        let count = (*table_ptr).NumEntries as usize;
        let rows_ptr = (*table_ptr).Table.as_ptr();
        let rows = std::slice::from_raw_parts(rows_ptr, count);

        for row in rows {
            if let Some(entry) = parse_route_row(row) {
                routes.push(entry);
            }
        }

        FreeMibTable(table_ptr as *const _);
    }
    routes
}

unsafe fn parse_route_row(row: &MIB_IPFORWARD_ROW2) -> Option<RouteEntry> {
    let dest_ip = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix)?;
    let next_hop_ip = sockaddr_inet_to_ip(&row.NextHop)?;
    let prefix_len = row.DestinationPrefix.PrefixLength;
    let is_default = prefix_len == 0 && dest_ip.is_unspecified();

    Some(RouteEntry {
        destination: format!("{}/{}", dest_ip, prefix_len),
        prefix_len,
        next_hop: next_hop_ip.to_string(),
        interface_index: row.InterfaceIndex,
        interface_luid: row.InterfaceLuid.Value,
        metric: row.Metric,
        is_default,
    })
}

unsafe fn sockaddr_inet_to_ip(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    match addr.si_family {
        AF_INET => {
            let bytes = addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        AF_INET6 => {
            let bytes = addr.Ipv6.sin6_addr.u.Byte;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_windows_routing_table() {
        let routes = enumerate_routes();
        assert!(!routes.is_empty(), "routing table should not be empty");
    }
}
