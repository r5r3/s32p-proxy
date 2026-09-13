//! `allowed_source_cidrs`, enforced where a connection is accepted.
//!
//! **Before the TLS handshake, not as a response.** A filter answering 403 would
//! make a refused source pay for a handshake first, and whatever code it
//! returned would tell a scanner it was refused by address rather than by
//! credential. Closing the connection before the handshake makes this what the
//! design says it is — a network control and defence in depth, not
//! authentication (companion §8.1) — and a refused source learns nothing.

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Debug, Default)]
pub struct SourceFilter {
    nets: Vec<IpNet>,
}

impl SourceFilter {
    pub fn new(nets: Vec<IpNet>) -> Self {
        Self { nets }
    }

    /// Whether a connection from `ip` may proceed. An empty list admits every
    /// source; `main` warns about that at startup.
    ///
    /// The address is canonicalised first. A listener bound to `[::]` sees an
    /// IPv4 client as `::ffff:10.0.0.7`, which no IPv4 network contains — so
    /// without this, configuring `10.0.0.0/24` on a dual-stack bind would refuse
    /// exactly the clients it names.
    pub fn allows(&self, ip: IpAddr) -> bool {
        if self.nets.is_empty() {
            return true;
        }
        let ip = ip.to_canonical();
        self.nets.iter().any(|net| net.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(nets: &[&str]) -> SourceFilter {
        SourceFilter::new(nets.iter().map(|n| n.parse().unwrap()).collect())
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_empty_list_admits_everyone() {
        assert!(SourceFilter::default().allows(ip("203.0.113.9")));
    }

    #[test]
    fn ipv4_membership() {
        let f = filter(&["10.0.0.0/24"]);
        assert!(f.allows(ip("10.0.0.7")));
        assert!(!f.allows(ip("10.0.1.7")));
    }

    #[test]
    fn ipv6_membership() {
        let f = filter(&["2001:db8::/32"]);
        assert!(f.allows(ip("2001:db8::1")));
        assert!(!f.allows(ip("2001:db9::1")));
    }

    #[test]
    fn a_mapped_ipv4_client_matches_its_ipv4_network() {
        // What a dual-stack `[::]` bind reports for an IPv4 peer.
        let f = filter(&["10.0.0.0/24"]);
        assert!(f.allows(ip("::ffff:10.0.0.7")));
        assert!(!f.allows(ip("::ffff:10.0.1.7")));
    }

    #[test]
    fn several_networks_are_a_union() {
        let f = filter(&["10.0.0.0/24", "192.0.2.0/24"]);
        assert!(f.allows(ip("192.0.2.1")));
        assert!(!f.allows(ip("198.51.100.1")));
    }
}
