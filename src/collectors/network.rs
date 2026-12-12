use crate::collectors::process::ProcessInfo;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsString};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeFlat, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA,
    DNS_TYPE_A, DNS_TYPE_AAAA,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub pid: u32,
    pub process_name: Option<String>,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub remote_domain: Option<String>,
    pub state: String,
    pub is_outbound_external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConnKey {
    protocol: String,
    pid: u32,
    remote_addr: String,
    remote_port: u16,
}

pub struct NetworkWatcher {
    known_keys: HashSet<ConnKey>,
    current: Vec<ConnectionInfo>,
    dns_cache: HashMap<IpAddr, String>,
    last_dns_refresh: Option<Instant>,
    dns_refresh_interval: Duration,
}

impl NetworkWatcher {
    pub fn new() -> Self {
        Self {
            known_keys: HashSet::new(),
            current: Vec::new(),
            dns_cache: HashMap::new(),
            last_dns_refresh: None,
            dns_refresh_interval: Duration::from_secs(10),
        }
    }

    pub fn poll_initial(&mut self, pid_map: &HashMap<u32, ProcessInfo>) -> Vec<ConnectionInfo> {
        self.refresh_dns_if_needed(true);
        let conns = self.collect_all(pid_map);
        self.known_keys = conns.iter().map(conn_key).collect();
        self.current = conns.clone();
        conns
    }

    pub fn poll(&mut self, pid_map: &HashMap<u32, ProcessInfo>) -> Vec<ConnectionInfo> {
        self.refresh_dns_if_needed(false);
        let conns = self.collect_all(pid_map);
        let mut newly_seen = Vec::new();
        let mut next_keys = HashSet::with_capacity(conns.len());

        for conn in &conns {
            let key = conn_key(conn);
            if !self.known_keys.contains(&key) && !next_keys.contains(&key) {
                newly_seen.push(conn.clone());
            }
            next_keys.insert(key);
        }

        self.known_keys = next_keys;
        self.current = conns;
        newly_seen
    }

    #[allow(dead_code)]
    pub fn current_connections(&self) -> Vec<ConnectionInfo> {
        self.current.clone()
    }

    fn refresh_dns_if_needed(&mut self, force: bool) {
        let should_refresh = force
            || self
                .last_dns_refresh
                .map(|t| t.elapsed() >= self.dns_refresh_interval)
                .unwrap_or(true);
        if !should_refresh {
            return;
        }
        self.last_dns_refresh = Some(Instant::now());
        let fresh = read_windows_dns_cache();
        // Merge fresh entries so recently evicted short-TTL domains remain resolvable for a while.
        if self.dns_cache.len() > 4096 {
            self.dns_cache.clear();
        }
        for (ip, domain) in fresh {
            self.dns_cache.insert(ip, domain);
        }
    }

    fn collect_all(&self, pid_map: &HashMap<u32, ProcessInfo>) -> Vec<ConnectionInfo> {
        let mut out = Vec::new();
        out.extend(enumerate_tcp_v4(pid_map, &self.dns_cache));
        out.extend(enumerate_tcp_v6(pid_map, &self.dns_cache));
        out.extend(enumerate_udp_v4(pid_map));
        out.extend(enumerate_udp_v6(pid_map));
        out
    }
}

fn conn_key(c: &ConnectionInfo) -> ConnKey {
    ConnKey {
        protocol: c.protocol.clone(),
        pid: c.pid,
        remote_addr: c.remote_addr.clone(),
        remote_port: c.remote_port,
    }
}

fn port_from_network_u32(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn is_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xfe00) != 0xfc00 // unique local fc00::/7
                && (v6.segments()[0] & 0xffc0) != 0xfe80 // link-local fe80::/10
        }
    }
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn enumerate_tcp_v4(
    pid_map: &HashMap<u32, ProcessInfo>,
    dns_cache: &HashMap<IpAddr, String>,
) -> Vec<ConnectionInfo> {
    let mut results = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let mut status = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return results;
        }

        let mut buf = vec![0u8; size as usize];
        status = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != NO_ERROR || (size as usize) < size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return results;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            results.push(parse_tcp_v4_row(row, pid_map, dns_cache));
        }
    }
    results
}

fn parse_tcp_v4_row(
    row: &MIB_TCPROW_OWNER_PID,
    pid_map: &HashMap<u32, ProcessInfo>,
    dns_cache: &HashMap<IpAddr, String>,
) -> ConnectionInfo {
    let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
    let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
    let local_port = port_from_network_u32(row.dwLocalPort);
    let remote_port = if row.dwState == 2 {
        0
    } else {
        port_from_network_u32(row.dwRemotePort)
    };
    let pid = row.dwOwningPid;
    let process_name = pid_map.get(&pid).map(|p| p.name.clone());
    let remote_domain = dns_cache.get(&remote_ip).cloned();
    let is_outbound_external = row.dwState != 2 && remote_port != 0 && is_external_ip(remote_ip);

    ConnectionInfo {
        protocol: "tcp4".to_string(),
        pid,
        process_name,
        local_addr: local_ip.to_string(),
        local_port,
        remote_addr: remote_ip.to_string(),
        remote_port,
        remote_domain,
        state: tcp_state_name(row.dwState).to_string(),
        is_outbound_external,
    }
}

fn enumerate_tcp_v6(
    pid_map: &HashMap<u32, ProcessInfo>,
    dns_cache: &HashMap<IpAddr, String>,
) -> Vec<ConnectionInfo> {
    let mut results = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let mut status = GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return results;
        }

        let mut buf = vec![0u8; size as usize];
        status = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != NO_ERROR || (size as usize) < size_of::<MIB_TCP6TABLE_OWNER_PID>() {
            return results;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            results.push(parse_tcp_v6_row(row, pid_map, dns_cache));
        }
    }
    results
}

fn parse_tcp_v6_row(
    row: &MIB_TCP6ROW_OWNER_PID,
    pid_map: &HashMap<u32, ProcessInfo>,
    dns_cache: &HashMap<IpAddr, String>,
) -> ConnectionInfo {
    let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
    let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
    let local_port = port_from_network_u32(row.dwLocalPort);
    let remote_port = if row.dwState == 2 {
        0
    } else {
        port_from_network_u32(row.dwRemotePort)
    };
    let pid = row.dwOwningPid;
    let process_name = pid_map.get(&pid).map(|p| p.name.clone());
    let remote_domain = dns_cache.get(&remote_ip).cloned();
    let is_outbound_external = row.dwState != 2 && remote_port != 0 && is_external_ip(remote_ip);

    ConnectionInfo {
        protocol: "tcp6".to_string(),
        pid,
        process_name,
        local_addr: local_ip.to_string(),
        local_port,
        remote_addr: remote_ip.to_string(),
        remote_port,
        remote_domain,
        state: tcp_state_name(row.dwState).to_string(),
        is_outbound_external,
    }
}

fn enumerate_udp_v4(pid_map: &HashMap<u32, ProcessInfo>) -> Vec<ConnectionInfo> {
    let mut results = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let mut status = GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return results;
        }

        let mut buf = vec![0u8; size as usize];
        status = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != NO_ERROR || (size as usize) < size_of::<MIB_UDPTABLE_OWNER_PID>() {
            return results;
        }

        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows: &[MIB_UDPROW_OWNER_PID] = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
            let pid = row.dwOwningPid;
            results.push(ConnectionInfo {
                protocol: "udp4".to_string(),
                pid,
                process_name: pid_map.get(&pid).map(|p| p.name.clone()),
                local_addr: local_ip.to_string(),
                local_port: port_from_network_u32(row.dwLocalPort),
                remote_addr: "0.0.0.0".to_string(),
                remote_port: 0,
                remote_domain: None,
                state: "BOUND".to_string(),
                is_outbound_external: false,
            });
        }
    }
    results
}

fn enumerate_udp_v6(pid_map: &HashMap<u32, ProcessInfo>) -> Vec<ConnectionInfo> {
    let mut results = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let mut status = GetExtendedUdpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return results;
        }

        let mut buf = vec![0u8; size as usize];
        status = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != NO_ERROR || (size as usize) < size_of::<MIB_UDP6TABLE_OWNER_PID>() {
            return results;
        }

        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows: &[MIB_UDP6ROW_OWNER_PID] =
            std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            let pid = row.dwOwningPid;
            results.push(ConnectionInfo {
                protocol: "udp6".to_string(),
                pid,
                process_name: pid_map.get(&pid).map(|p| p.name.clone()),
                local_addr: local_ip.to_string(),
                local_port: port_from_network_u32(row.dwLocalPort),
                remote_addr: "::".to_string(),
                remote_port: 0,
                remote_domain: None,
                state: "BOUND".to_string(),
                is_outbound_external: false,
            });
        }
    }
    results
}

#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    record_type: u16,
    data_length: u16,
    flags: u32,
}

type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;

/// Reads Windows' local DNS client cache without issuing any network traffic.
pub fn read_windows_dns_cache() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    unsafe {
        let dll_wide: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        let module = LoadLibraryW(dll_wide.as_ptr());
        if module.is_null() {
            return map;
        }

        let Some(proc_addr) = GetProcAddress(module, b"DnsGetCacheDataTable\0".as_ptr()) else {
            return map;
        };
        let get_cache: DnsGetCacheDataTableFn = std::mem::transmute(proc_addr);

        let mut head: *mut DnsCacheEntry = null_mut();
        if get_cache(&mut head) == 0 || head.is_null() {
            return map;
        }

        let mut curr = head;
        while !curr.is_null() {
            let next = (*curr).next;
            let rec_type = (*curr).record_type;
            let name_ptr = (*curr).name;

            if !name_ptr.is_null() && (rec_type == DNS_TYPE_A || rec_type == DNS_TYPE_AAAA) {
                let domain = wide_ptr_to_string(name_ptr);
                if !domain.is_empty() {
                    query_cached_dns_records(name_ptr, rec_type, &domain, &mut map);
                }
            }

            if !name_ptr.is_null() {
                DnsFree(name_ptr as *const c_void, DnsFreeFlat);
            }
            DnsFree(curr as *const c_void, DnsFreeFlat);
            curr = next;
        }
    }
    map
}

unsafe fn query_cached_dns_records(
    name_ptr: *const u16,
    rec_type: u16,
    domain: &str,
    map: &mut HashMap<IpAddr, String>,
) {
    let mut rec_ptr: *mut DNS_RECORDA = null_mut();
    let status = DnsQuery_W(
        name_ptr,
        rec_type,
        DNS_QUERY_NO_WIRE_QUERY,
        null_mut(),
        &mut rec_ptr,
        null_mut(),
    );
    if status != 0 || rec_ptr.is_null() {
        return;
    }

    let mut curr = rec_ptr;
    while !curr.is_null() {
        match (*curr).wType {
            DNS_TYPE_A => {
                let ip = IpAddr::V4(Ipv4Addr::from((*curr).Data.A.IpAddress.to_ne_bytes()));
                map.entry(ip).or_insert_with(|| domain.to_string());
            }
            DNS_TYPE_AAAA => {
                let ip = IpAddr::V6(Ipv6Addr::from((*curr).Data.AAAA.Ip6Address.IP6Byte));
                map.entry(ip).or_insert_with(|| domain.to_string());
            }
            _ => {}
        }
        curr = (*curr).pNext;
    }

    DnsFree(rec_ptr as *const c_void, DnsFreeRecordList);
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    OsString::from_wide(std::slice::from_raw_parts(ptr, len))
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_live_connections_and_dns_cache() {
        let mut watcher = NetworkWatcher::new();
        let conns = watcher.poll_initial(&HashMap::new());
        assert!(!conns.is_empty(), "expected at least one active socket");
    }

    #[test]
    fn detects_external_vs_private_ips() {
        assert!(!is_external_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_external_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(is_external_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
