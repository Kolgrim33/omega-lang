// Minimal IPv4 + CIDR support. Deliberately hand-rolled with zero
// dependencies for the MVP; a real release would likely swap this for a
// crate like `ipnet`, but keeping this self-contained makes the language
// core easy to read end to end.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub base: u32,
    pub prefix: u8,
}

/// Safety cap on how many hosts a single `discover`/`scan` will iterate,
/// so a stray "target 0.0.0.0/0" can't make Omega try to sweep the whole
/// internet.
pub const MAX_HOSTS_PER_TARGET: usize = 256;

impl Cidr {
    pub fn parse(input: &str) -> Result<Cidr, String> {
        let (addr_part, prefix_part) = match input.split_once('/') {
            Some((a, p)) => (a, p),
            None => (input, "32"),
        };
        let base = parse_ipv4(addr_part)?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("invalid CIDR prefix in '{}'", input))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix out of range in '{}'", input));
        }
        Ok(Cidr { base, prefix })
    }

    pub fn contains(&self, ip: u32) -> bool {
        if self.prefix == 0 {
            return true;
        }
        let mask = mask_for_prefix(self.prefix);
        (self.base & mask) == (ip & mask)
    }

    /// Host addresses in the network, in order, capped at
    /// MAX_HOSTS_PER_TARGET. For /31 and /32 this just yields the address
    /// itself (point-to-point / single host), matching how people actually
    /// write `target 192.168.1.1`.
    pub fn hosts(&self) -> Vec<u32> {
        if self.prefix >= 31 {
            return vec![self.base];
        }
        let mask = mask_for_prefix(self.prefix);
        let network = self.base & mask;
        let broadcast = network | !mask;
        let mut out = Vec::new();
        let mut addr = network + 1; // skip network address
        while addr < broadcast && out.len() < MAX_HOSTS_PER_TARGET {
            out.push(addr);
            addr += 1;
        }
        out
    }
}

fn mask_for_prefix(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

pub fn parse_ipv4(s: &str) -> Result<u32, String> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return Err(format!("invalid IPv4 address '{}'", s));
    }
    let mut octets = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        octets[i] = p
            .parse::<u8>()
            .map_err(|_| format!("invalid IPv4 address '{}'", s))?;
    }
    Ok(u32::from_be_bytes(octets))
}

pub fn format_ipv4(ip: u32) -> String {
    let b = ip.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_round_trips_through_format_ipv4() {
        let ip = parse_ipv4("192.168.1.42").unwrap();
        assert_eq!(format_ipv4(ip), "192.168.1.42");
    }

    #[test]
    fn parse_ipv4_rejects_wrong_octet_count_and_out_of_range_octets() {
        assert!(parse_ipv4("1.2.3").is_err());
        assert!(parse_ipv4("1.2.3.4.5").is_err());
        assert!(parse_ipv4("1.2.3.256").is_err());
        assert!(parse_ipv4("not.an.ip.addr").is_err());
    }

    #[test]
    fn cidr_parse_defaults_to_slash_32_for_a_bare_address() {
        let c = Cidr::parse("10.0.0.1").unwrap();
        assert_eq!(c.prefix, 32);
        assert_eq!(c.hosts(), vec![parse_ipv4("10.0.0.1").unwrap()]);
    }

    #[test]
    fn cidr_parse_rejects_prefix_over_32() {
        assert!(Cidr::parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn slash_24_hosts_excludes_network_and_broadcast_addresses() {
        let c = Cidr::parse("192.168.1.0/24").unwrap();
        let hosts = c.hosts();
        // A /24 has 254 usable host addresses (.1 through .254).
        assert_eq!(hosts.len(), 254);
        assert_eq!(format_ipv4(hosts[0]), "192.168.1.1");
        assert_eq!(format_ipv4(*hosts.last().unwrap()), "192.168.1.254");
        assert!(!hosts.contains(&parse_ipv4("192.168.1.0").unwrap())); // network
        assert!(!hosts.contains(&parse_ipv4("192.168.1.255").unwrap())); // broadcast
    }

    #[test]
    fn slash_31_and_slash_32_yield_just_the_base_address() {
        let p2p = Cidr::parse("10.0.0.0/31").unwrap();
        assert_eq!(p2p.hosts(), vec![parse_ipv4("10.0.0.0").unwrap()]);
        let single = Cidr::parse("10.0.0.5/32").unwrap();
        assert_eq!(single.hosts(), vec![parse_ipv4("10.0.0.5").unwrap()]);
    }

    #[test]
    fn large_ranges_are_capped_at_max_hosts_per_target() {
        // A /16 would otherwise yield 65,534 host addresses.
        let c = Cidr::parse("10.0.0.0/16").unwrap();
        assert_eq!(c.hosts().len(), MAX_HOSTS_PER_TARGET);
    }

    #[test]
    fn contains_respects_the_full_prefix_including_slash_0() {
        let any = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(any.contains(parse_ipv4("8.8.8.8").unwrap()));
        let narrow = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(narrow.contains(parse_ipv4("192.168.1.1").unwrap()));
        assert!(!narrow.contains(parse_ipv4("192.168.2.1").unwrap()));
    }
}
