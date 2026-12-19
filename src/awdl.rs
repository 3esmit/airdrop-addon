//! Discover an existing awdlN link without opening the physical adapter.
//! Only the dedicated MT7925 with Wintun has been tested on hardware.
//! A virtual adapter's type alone cannot distinguish AWDL from a VPN.

use std::net::{Ipv6Addr, SocketAddrV6};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_PROP_VIRTUAL,
    MIB_IF_ROW2, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET6, IpDadStatePreferred};
use windows::core::GUID;
use windows_registry::LOCAL_MACHINE;

fn from_wide(raw: &[u16]) -> String {
    String::from_utf16_lossy(&raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())])
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    pub alias: String,
    pub address: SocketAddrV6,
    // An index can be reused between the picker and the user's answer.
    guid: GUID,
}

impl Link {
    pub fn is_current(&self) -> bool {
        scan().is_ok_and(|links| links.contains(self))
    }
}

#[derive(Debug)]
pub enum Unavailable {

    NotReady,
    LookupFailed,
}

fn named_link(name: &str) -> bool {
    name.to_ascii_lowercase().strip_prefix("awdl").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn service(instance: &str) -> Option<String> {
    LOCAL_MACHINE.open(format!(r"SYSTEM\CurrentControlSet\Enum\{instance}")).ok()?.get_string("Service").ok()
}

fn tunnel(row: &MIB_IF_ROW2) -> bool {
    // HardwareInterface is bit zero of InterfaceAndOperStatusFlags.
    if row.InterfaceAndOperStatusFlags._bitfield & 1 != 0 {
        return false;
    }
    let path = format!(r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{{{:?}}}\Connection", row.InterfaceGuid);
    let driver = LOCAL_MACHINE.open(path).and_then(|k| k.get_string("PnpInstanceID")).ok().and_then(|id| service(&id));
    driver.is_some_and(|s| supported_tunnel(row.Type, &s))
}

fn supported_tunnel(kind: u32, service: &str) -> bool {
    match kind {
        IF_TYPE_PROP_VIRTUAL => service.eq_ignore_ascii_case("wintun"),
        IF_TYPE_ETHERNET_CSMACD => service.eq_ignore_ascii_case("tap0901"),
        _ => false,
    }
}

fn source(ip: Ipv6Addr) -> bool {
    // AWDL uses modified EUI-64, not the extra random address Windows assigns.
    // The MAC reconstructed from the interface identifier must be unicast.
    let b = ip.octets();
    b[..8] == [0xfe, 0x80, 0, 0, 0, 0, 0, 0] && b[8] & 1 == 0 && b[11..13] == [0xff, 0xfe]
}

fn link(row: &MIB_IF_ROW2, addresses: &[MIB_UNICASTIPADDRESS_ROW]) -> Option<Link> {
    if row.InterfaceIndex == 0 {
        return None;
    }
    let mut local = addresses.iter().filter_map(|a| {
        if a.InterfaceIndex != row.InterfaceIndex || a.SkipAsSource || a.DadState != IpDadStatePreferred {
            return None;
        }
        // SAFETY: the table is requested with AF_INET6 only.
        let ip = Ipv6Addr::from(unsafe { a.Address.Ipv6.sin6_addr.u.Byte });
        source(ip).then_some(ip)
    });
    let ip = local.next()?;
    if local.any(|other| other != ip) {
        return None;
    }
    Some(Link {
        alias: from_wide(&row.Alias),
        address: SocketAddrV6::new(ip, 0, 0, row.InterfaceIndex),
        guid: row.InterfaceGuid,
    })
}

fn scan() -> Result<Vec<Link>, Unavailable> {
    let mut adapters = std::ptr::null_mut();
    let mut addresses = std::ptr::null_mut();
    // SAFETY: each successful IP Helper call returns NumEntries contiguous
    // rows. Copy the selected values before freeing both tables.
    unsafe {
        GetIfTable2(&mut adapters).ok().map_err(|_| Unavailable::LookupFailed)?;
        if GetUnicastIpAddressTable(AF_INET6, &mut addresses).is_err() {
            FreeMibTable(adapters.cast());
            return Err(Unavailable::LookupFailed);
        }
        let rows = std::slice::from_raw_parts(std::ptr::addr_of!((*adapters).Table).cast::<MIB_IF_ROW2>(), (*adapters).NumEntries as usize);
        let ips = std::slice::from_raw_parts(std::ptr::addr_of!((*addresses).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(), (*addresses).NumEntries as usize);
        let found = select(rows, ips, tunnel);
        FreeMibTable(addresses.cast());
        FreeMibTable(adapters.cast());
        found
    }
}

fn select(
    rows: &[MIB_IF_ROW2], ips: &[MIB_UNICASTIPADDRESS_ROW], verified: impl Fn(&MIB_IF_ROW2) -> bool,
) -> Result<Vec<Link>, Unavailable> {
    let mut found = Vec::new();
    let mut pending = false;
    for row in rows {
        // GetIfTable2 keeps rows for tunnels whose driver is no longer present.
        if row.OperStatus != IfOperStatusUp {
            continue;
        }
        let alias = from_wide(&row.Alias);
        if !named_link(&alias) || !verified(row) {
            continue;
        }
        pending = true;
        // mDNS selects by name, TCP by index. They must identify the same adapter.
        // A stale row cannot attract mDNS without a preferred IPv6 address.
        if rows.iter().any(|other| {
            other.InterfaceIndex != row.InterfaceIndex && from_wide(&other.Alias).eq_ignore_ascii_case(&alias)
                && (other.OperStatus == IfOperStatusUp
                    || ips.iter().any(|ip| ip.InterfaceIndex == other.InterfaceIndex && ip.DadState == IpDadStatePreferred))
        }) {
            continue;
        }
        if let Some(candidate) = link(row, ips) {
            found.push(candidate);
        }
    }
    if pending && found.is_empty() {
        return Err(Unavailable::NotReady);
    }
    found.sort_by(|a, b| a.alias.cmp(&b.alias));
    Ok(found)
}

pub fn links() -> Result<Vec<Link>, Unavailable> { scan() }

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(alias: &str, index: u32, kind: u32) -> MIB_IF_ROW2 {
        let mut row = MIB_IF_ROW2 { InterfaceIndex: index, Type: kind, OperStatus: IfOperStatusUp, ..Default::default() };
        for (out, c) in row.Alias.iter_mut().zip(alias.encode_utf16()) { *out = c; }
        row
    }

    fn address(index: u32, ip: &str) -> MIB_UNICASTIPADDRESS_ROW {
        let mut row = MIB_UNICASTIPADDRESS_ROW { InterfaceIndex: index, DadState: IpDadStatePreferred, ..Default::default() };
        row.Address.Ipv6.sin6_addr.u.Byte = ip.parse::<Ipv6Addr>().unwrap().octets();
        row
    }

    #[test]
    fn airdrop_distinguishes_the_radio_from_the_tunnel() {
        assert!(!supported_tunnel(IF_TYPE_PROP_VIRTUAL, "mtkwecx"));
        assert!(!supported_tunnel(IF_TYPE_ETHERNET_CSMACD, "wintun"));
        assert!(!supported_tunnel(IF_TYPE_PROP_VIRTUAL, "unrelated"));
        for alias in ["Wi-Fi", "Ethernet", "awdl", "awdl0 VPN", "NotAWDL0"] {
            assert!(!named_link(alias));
        }
    }

    #[test]
    fn airdrop_keeps_each_radio_scoped_and_prefers_the_eui64() {
        let adapters = [adapter("AWDL2", 9, IF_TYPE_ETHERNET_CSMACD), adapter("awdl0", 7, IF_TYPE_PROP_VIRTUAL),
            adapter("VPN", 13, IF_TYPE_PROP_VIRTUAL)];
        let ip = "fe80::89:1aff:fe02:4567";
        let ips = [address(7, "fe80::4567"), address(9, ip), address(7, ip), address(13, ip)];
        let found = select(&adapters, &ips, |row| supported_tunnel(row.Type, if row.InterfaceIndex == 9 { "tap0901" } else { "Wintun" })).unwrap();
        assert_eq!(found.len(), 2);
        for (name, index) in [("awdl0", 7), ("AWDL2", 9)] {
            let link = found.iter().find(|x| x.alias == name).unwrap();
            assert_eq!(link.address, SocketAddrV6::new(ip.parse().unwrap(), 0, 0, index));
            let mut replaced = link.clone();
            replaced.guid = GUID::from_u128(1);
            assert!(!found.contains(&replaced));
        }
    }

    #[test]
    fn airdrop_ignores_absent_tunnels_left_in_the_ip_table() {
        use windows::Win32::NetworkManagement::Ndis::{IfOperStatusNotPresent, IfOperStatusUnknown, IfOperStatusDown};
        let mut row = adapter("awdl0", 7, IF_TYPE_PROP_VIRTUAL);
        for state in [IfOperStatusUnknown, IfOperStatusNotPresent, IfOperStatusDown] {
            row.OperStatus = state;
            assert!(select(&[row], &[], |_| true).unwrap().is_empty());
        }
        row.OperStatus = IfOperStatusUp;
        assert!(matches!(select(&[row], &[], |_| true), Err(Unavailable::NotReady)));
    }

    #[test]
    fn airdrop_reuses_a_stale_alias_only_when_mdns_cannot_select_it() {
        use windows::Win32::NetworkManagement::Ndis::IfOperStatusDown;
        let active = adapter("awdl0", 9, IF_TYPE_PROP_VIRTUAL);
        let mut stale = adapter("AWDL0", 7, IF_TYPE_PROP_VIRTUAL);
        stale.OperStatus = IfOperStatusDown;
        let ip = address(9, "fe80::89:1aff:fe02:4567");
        let random = address(7, "fe80::4567");
        let pending = MIB_UNICASTIPADDRESS_ROW { DadState: Default::default(), ..random };
        for ips in [&[ip][..], &[ip, pending][..]] {
            let found = select(&[stale, active], ips, |_| true).unwrap();
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].address.scope_id(), 9);
        }
        assert!(matches!(select(&[stale, active], &[ip, random], |_| true), Err(Unavailable::NotReady)));
    }

    #[test]
    fn airdrop_rejects_unready_or_ambiguous_adapters() {
        let row = adapter("awdl0", 9, IF_TYPE_PROP_VIRTUAL);
        let ip = address(9, "fe80::89:1aff:fe02:4567");
        let other = address(9, "fe80::89:1aff:fe02:4568");
        assert!(select(&[row], &[ip], |_| false).unwrap().is_empty());
        assert!(matches!(select(&[row, adapter("AWDL0", 12, row.Type)], &[ip], |_| true), Err(Unavailable::NotReady)));
        assert!(matches!(select(&[row], &[ip, other], |_| true), Err(Unavailable::NotReady)));
        for bad in [MIB_UNICASTIPADDRESS_ROW { SkipAsSource: true, ..ip },
                    MIB_UNICASTIPADDRESS_ROW { DadState: Default::default(), ..ip },
                    address(9, "fe80::1"), address(9, "fd00::89:1aff:fe02:4567"), address(8, "fe80::89:1aff:fe02:4567")] {
            assert!(matches!(select(&[row], &[bad], |_| true), Err(Unavailable::NotReady)));
        }
    }
}
