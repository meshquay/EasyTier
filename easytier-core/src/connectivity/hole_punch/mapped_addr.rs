//! What a TCP, FakeTCP or UDP hole-punch round may dial or send to (plan
//! item H1, "dial anywhere").
//!
//! A punch round dials, sprays SYNs or sends UDP punch packets to addresses
//! the peer sent. Without these checks a peer that is allowed to punch could
//! make this node send to a LAN address, to the overlay, to a local service or
//! to a third party: up to 1,000 dials in a sweep round, 256 SYNs in a spray
//! round, and over a thousand UDP packets per request. So a punch target must
//! be a global unicast IPv4 address.
//!
//! IPv6 targets are refused in every round: punching is IPv4-only here (the
//! TCP initiator maps an IPv4 bind; UDP punch sockets and `public_ips` are
//! IPv4), as it was in Giga's 2.6.3, so nothing is lost.
//!
//! How many rounds may run is `round_limits`'s business.
#![cfg_attr(not(feature = "tcp-hole-punch"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use cidr::Ipv4Inet;

use crate::config::PeerId;

/// Lab builds and unit tests let private, shared (CGNAT), overlay,
/// documentation and benchmarking addresses through: lab networks (network
/// namespaces, WSL, Hyper-V) and the test doubles stand in for the internet
/// with them. The other refusals hold in every build. Lab builds come from the
/// `faketcp-lab-private-addrs` cargo feature, which release builds never
/// enable.
pub(crate) const LAB_PRIVATE_ADDRS: bool = cfg!(any(test, feature = "faketcp-lab-private-addrs"));

/// Why a mapped address is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    PortZero,
    Unspecified,
    /// 0.0.0.0/8.
    ThisNetwork,
    /// 127.0.0.0/8.
    Loopback,
    /// 169.254.0.0/16.
    LinkLocal,
    /// 224.0.0.0/4.
    Multicast,
    /// 255.255.255.255.
    Broadcast,
    /// 240.0.0.0/4.
    Reserved,
    /// 192.0.0.0/24.
    ProtocolAssignments,
    /// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
    Private,
    /// 100.64.0.0/10 (carrier-grade NAT).
    Shared,
    /// 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.
    Documentation,
    /// 198.18.0.0/15.
    Benchmarking,
    /// This node's own virtual network.
    Overlay,
    /// Any IPv6 address, IPv4-mapped ones included.
    Ipv6,
}

impl Refusal {
    /// Whether lab builds let an address refused for this reason through.
    pub(crate) fn lab_relaxable(self) -> bool {
        matches!(
            self,
            Self::Private | Self::Shared | Self::Documentation | Self::Benchmarking | Self::Overlay
        )
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PortZero => "port 0",
            Self::Unspecified => "unspecified address",
            Self::ThisNetwork => "0.0.0.0/8 address",
            Self::Loopback => "loopback address",
            Self::LinkLocal => "link-local address",
            Self::Multicast => "multicast address",
            Self::Broadcast => "broadcast address",
            Self::Reserved => "reserved 240.0.0.0/4 address",
            Self::ProtocolAssignments => "192.0.0.0/24 address",
            Self::Private => "private address",
            Self::Shared => "carrier-grade NAT address",
            Self::Documentation => "documentation address",
            Self::Benchmarking => "benchmarking address",
            Self::Overlay => "address in this node's virtual network",
            Self::Ipv6 => "IPv6 address",
        })
    }
}

/// Why an IPv4 address is not global unicast, or `None` if it is.
pub(crate) fn classify_ipv4(ip: Ipv4Addr) -> Option<Refusal> {
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        _ if ip.is_unspecified() => Refusal::Unspecified,
        _ if ip.is_broadcast() => Refusal::Broadcast,
        (0, ..) => Refusal::ThisNetwork,
        (127, ..) => Refusal::Loopback,
        (169, 254, _) => Refusal::LinkLocal,
        (224..=239, ..) => Refusal::Multicast,
        (240..=255, ..) => Refusal::Reserved,
        (10, ..) | (172, 16..=31, _) | (192, 168, _) => Refusal::Private,
        (100, 64..=127, _) => Refusal::Shared,
        (192, 0, 0) => Refusal::ProtocolAssignments,
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => Refusal::Documentation,
        (198, 18..=19, _) => Refusal::Benchmarking,
        _ => return None,
    })
}

/// What a check knows about the round.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Rules {
    /// Let lab-relaxable refusals through.
    pub lab: bool,
    /// This node's virtual IPv4 address and network.
    pub overlay: Option<Ipv4Inet>,
}

fn check_ipv4(ip: Ipv4Addr, rules: &Rules) -> Option<Refusal> {
    classify_ipv4(ip).or_else(|| {
        rules
            .overlay
            .is_some_and(|overlay| overlay.contains(&ip))
            .then_some(Refusal::Overlay)
    })
}

/// Checks a mapped address that a round would dial or spray at.
pub(crate) fn check(addr: SocketAddr, rules: &Rules) -> Result<(), Refusal> {
    if addr.port() == 0 {
        return Err(Refusal::PortZero);
    }
    let refusal = match addr.ip() {
        IpAddr::V4(ip) => check_ipv4(ip, rules),
        IpAddr::V6(_) => Some(Refusal::Ipv6),
    };
    match refusal {
        Some(refusal) if !(rules.lab && refusal.lab_relaxable()) => Err(refusal),
        _ => Ok(()),
    }
}

/// The checks that need no knowledge of the round: `tcp.rs`'s
/// `validate_mapped_addr`, for every mapped address, this node's own included.
pub(crate) fn validate(addr: SocketAddr, is_v6: bool) -> anyhow::Result<SocketAddr> {
    let rules = Rules {
        lab: LAB_PRIVATE_ADDRS,
        overlay: None,
    };
    if let Err(refusal) = check(addr, &rules) {
        anyhow::bail!("invalid TCP hole-punch mapped address {addr}: {refusal}");
    }
    anyhow::ensure!(
        addr.is_ipv6() == is_v6,
        "TCP hole-punch address family mismatch"
    );
    Ok(addr)
}

/// Whether the checks of peer-sent targets apply the lab rules.
fn lab() -> bool {
    #[cfg(test)]
    if release_rules::ON.with(std::cell::Cell::get) {
        return false;
    }
    LAB_PRIVATE_ADDRS
}

/// Checks the mapped address a peer sent for a TCP or FakeTCP round, before
/// the round opens a socket, holds a mapping, dials or sprays toward it.
/// `overlay` is this node's virtual IPv4 address and network.
pub(crate) fn check_peer_addr(
    peer_id: Option<PeerId>,
    addr: SocketAddr,
    overlay: Option<Ipv4Inet>,
) -> anyhow::Result<()> {
    let rules = Rules {
        lab: lab(),
        overlay,
    };
    check(addr, &rules).map_err(|refusal| {
        tracing::info!(
            ?peer_id,
            %addr,
            %refusal,
            "TCP hole-punch mapped address refused"
        );
        anyhow::anyhow!("TCP hole-punch mapped address refused: {refusal}")
    })
}

/// Checks a UDP punch target the peer sent, before any packet goes to it.
pub(crate) fn check_udp_target(addr: SocketAddr) -> anyhow::Result<()> {
    let rules = Rules {
        lab: lab(),
        overlay: None,
    };
    check(addr, &rules).map_err(|refusal| {
        tracing::info!(%addr, %refusal, "UDP hole-punch target refused");
        anyhow::anyhow!("UDP hole-punch target refused: {refusal}")
    })
}

/// The UDP punch target addresses the peer sent that pass the checks, in
/// order. Refuses the request, before any packet is sent, if none passes.
pub(crate) fn udp_target_ips(ips: &[Ipv4Addr]) -> anyhow::Result<Vec<Ipv4Addr>> {
    let rules = Rules {
        lab: lab(),
        overlay: None,
    };
    let mut allowed = Vec::with_capacity(ips.len());
    for ip in ips {
        // Only the address is checked here, with a stand-in port: hard-sym
        // ports are this node's, and the easy-sym port range comes from the
        // request and is bounded by its handler.
        match check(SocketAddr::new((*ip).into(), 1), &rules) {
            Ok(()) => allowed.push(*ip),
            Err(refusal) => {
                tracing::info!(%ip, %refusal, "UDP hole-punch target address dropped");
            }
        }
    }
    anyhow::ensure!(
        !allowed.is_empty(),
        "UDP hole-punch request refused: no allowed target address"
    );
    Ok(allowed)
}

/// Tests that need the release-build rules for peer-sent targets switch them
/// on for their own thread. A current-thread tokio runtime, the default of
/// `#[tokio::test]`, runs the test's tasks on that thread too.
#[cfg(test)]
pub(crate) mod release_rules {
    use std::cell::Cell;

    thread_local! {
        pub(super) static ON: Cell<bool> = const { Cell::new(false) };
    }

    /// Applies the release-build rules on this thread until it is dropped.
    pub(crate) struct ReleaseRules(());

    pub(crate) fn on() -> ReleaseRules {
        ON.with(|on| on.set(true));
        ReleaseRules(())
    }

    impl Drop for ReleaseRules {
        fn drop(&mut self) {
            ON.with(|on| on.set(false));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE: Rules = Rules {
        lab: false,
        overlay: None,
    };
    const LAB: Rules = Rules {
        lab: true,
        overlay: None,
    };

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// Every non-global IPv4 range, with its first, an inner and its last address.
    const REFUSED_IPV4: &[(&str, Refusal)] = &[
        ("0.0.0.0", Refusal::Unspecified),
        ("0.0.0.1", Refusal::ThisNetwork),
        ("0.255.255.255", Refusal::ThisNetwork),
        ("127.0.0.0", Refusal::Loopback),
        ("127.0.0.1", Refusal::Loopback),
        ("127.255.255.255", Refusal::Loopback),
        ("169.254.0.0", Refusal::LinkLocal),
        ("169.254.169.254", Refusal::LinkLocal),
        ("169.254.255.255", Refusal::LinkLocal),
        ("224.0.0.0", Refusal::Multicast),
        ("224.0.0.1", Refusal::Multicast),
        ("239.255.255.255", Refusal::Multicast),
        ("255.255.255.255", Refusal::Broadcast),
        ("240.0.0.0", Refusal::Reserved),
        ("250.1.2.3", Refusal::Reserved),
        ("255.255.255.254", Refusal::Reserved),
        ("10.0.0.0", Refusal::Private),
        ("10.233.1.2", Refusal::Private),
        ("10.255.255.255", Refusal::Private),
        ("172.16.0.0", Refusal::Private),
        ("172.20.1.1", Refusal::Private),
        ("172.31.255.255", Refusal::Private),
        ("192.168.0.0", Refusal::Private),
        ("192.168.1.1", Refusal::Private),
        ("192.168.255.255", Refusal::Private),
        ("100.64.0.0", Refusal::Shared),
        ("100.100.100.100", Refusal::Shared),
        ("100.127.255.255", Refusal::Shared),
        ("192.0.0.0", Refusal::ProtocolAssignments),
        ("192.0.0.170", Refusal::ProtocolAssignments),
        ("192.0.0.255", Refusal::ProtocolAssignments),
        ("192.0.2.0", Refusal::Documentation),
        ("192.0.2.1", Refusal::Documentation),
        ("192.0.2.255", Refusal::Documentation),
        ("198.51.100.0", Refusal::Documentation),
        ("198.51.100.2", Refusal::Documentation),
        ("198.51.100.255", Refusal::Documentation),
        ("203.0.113.0", Refusal::Documentation),
        ("203.0.113.7", Refusal::Documentation),
        ("203.0.113.255", Refusal::Documentation),
        ("198.18.0.0", Refusal::Benchmarking),
        ("198.18.233.2", Refusal::Benchmarking),
        ("198.19.255.255", Refusal::Benchmarking),
    ];

    /// Global unicast addresses, including the neighbours of every refused range.
    const ACCEPTED_IPV4: &[&str] = &[
        "1.0.0.0",
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "114.114.114.114",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.255",
        "192.0.3.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.5.5.5",
        "223.255.255.255",
    ];

    #[test]
    fn release_rules_refuse_every_non_global_ipv4_range() {
        for (ip, expected) in REFUSED_IPV4 {
            let ip: Ipv4Addr = ip.parse().unwrap();
            assert_eq!(classify_ipv4(ip), Some(*expected), "{ip}");
            let addr = SocketAddr::new(ip.into(), 31000);
            assert_eq!(check(addr, &RELEASE), Err(*expected), "{addr}");
        }
    }

    #[test]
    fn release_rules_accept_global_unicast_ipv4() {
        for ip in ACCEPTED_IPV4 {
            let ip: Ipv4Addr = ip.parse().unwrap();
            assert_eq!(classify_ipv4(ip), None, "{ip}");
            for port in [1, 443, 31000, u16::MAX] {
                let addr = SocketAddr::new(ip.into(), port);
                assert_eq!(check(addr, &RELEASE), Ok(()), "{addr}");
            }
        }
    }

    #[test]
    fn port_zero_is_refused_in_every_build() {
        for rules in [RELEASE, LAB] {
            assert_eq!(check(addr("1.1.1.1:0"), &rules), Err(Refusal::PortZero));
            assert_eq!(check(addr("10.0.0.1:0"), &rules), Err(Refusal::PortZero));
        }
    }

    #[test]
    fn the_overlay_range_is_refused() {
        // A public overlay range, so only the overlay check can refuse it.
        let rules = Rules {
            overlay: Some("1.2.3.4/24".parse().unwrap()),
            ..RELEASE
        };
        assert_eq!(check(addr("1.2.3.0:31000"), &rules), Err(Refusal::Overlay));
        assert_eq!(check(addr("1.2.3.4:31000"), &rules), Err(Refusal::Overlay));
        assert_eq!(
            check(addr("1.2.3.200:31000"), &rules),
            Err(Refusal::Overlay)
        );
        assert_eq!(check(addr("1.2.4.1:31000"), &rules), Ok(()));
        assert_eq!(check(addr("1.2.2.255:31000"), &rules), Ok(()));
        // The usual private overlay is refused as private first.
        let rules = Rules {
            overlay: Some("10.144.144.1/24".parse().unwrap()),
            ..RELEASE
        };
        assert_eq!(
            check(addr("10.144.144.9:31000"), &rules),
            Err(Refusal::Private)
        );
    }

    #[test]
    fn lab_rules_relax_only_private_shared_overlay_documentation_and_benchmarking() {
        let lab = Rules {
            overlay: Some("1.2.3.4/24".parse().unwrap()),
            ..LAB
        };
        for (ip, refusal) in REFUSED_IPV4 {
            let addr = SocketAddr::new(ip.parse::<Ipv4Addr>().unwrap().into(), 31000);
            let expected = if refusal.lab_relaxable() {
                Ok(())
            } else {
                Err(*refusal)
            };
            assert_eq!(check(addr, &lab), expected, "{addr}");
        }
        assert_eq!(check(addr("1.2.3.9:31000"), &lab), Ok(()));
        for refusal in [
            Refusal::PortZero,
            Refusal::Unspecified,
            Refusal::ThisNetwork,
            Refusal::Loopback,
            Refusal::LinkLocal,
            Refusal::Multicast,
            Refusal::Broadcast,
            Refusal::Reserved,
            Refusal::ProtocolAssignments,
            Refusal::Ipv6,
        ] {
            assert!(!refusal.lab_relaxable(), "{refusal}");
        }
        // Lab rules still refuse IPv6.
        assert_eq!(
            check(addr("[2001:4860::8888]:31000"), &lab),
            Err(Refusal::Ipv6)
        );
    }

    /// Asserts that a release build refuses `target` for `refusal`, as a TCP
    /// or FakeTCP mapped address and as a UDP punch target.
    fn assert_release_refuses(target: SocketAddr, refusal: Refusal) {
        assert_eq!(check(target, &RELEASE), Err(refusal), "{target}");
        let _release = release_rules::on();
        assert!(check_peer_addr(Some(2), target, None).is_err(), "{target}");
        assert!(check_udp_target(target).is_err(), "{target}");
        if let (IpAddr::V4(ip), false) = (target.ip(), refusal == Refusal::PortZero) {
            assert!(udp_target_ips(&[ip]).is_err(), "{target}");
        }
    }

    /// One test per refused range or kind, so each shows up by name.
    macro_rules! refuses {
        ($($name:ident: $refusal:expr => [$($text:literal),+ $(,)?];)+) => {$(
            #[test]
            fn $name() {
                for text in [$($text),+] {
                    assert_release_refuses(addr(text), $refusal);
                }
            }
        )+};
    }

    refuses! {
        refuses_cgnat_100_64_0_0_10: Refusal::Shared =>
            ["100.64.0.0:31000", "100.100.100.100:31000", "100.127.255.255:31000"];
        refuses_private_10_0_0_0_8: Refusal::Private =>
            ["10.0.0.0:31000", "10.233.1.2:31000", "10.255.255.255:31000"];
        refuses_private_172_16_0_0_12: Refusal::Private =>
            ["172.16.0.0:31000", "172.20.1.1:31000", "172.31.255.255:31000"];
        refuses_private_192_168_0_0_16: Refusal::Private =>
            ["192.168.0.0:31000", "192.168.1.1:31000", "192.168.255.255:31000"];
        refuses_loopback_127_0_0_0_8: Refusal::Loopback =>
            ["127.0.0.0:31000", "127.0.0.1:31000", "127.255.255.255:31000"];
        refuses_link_local_169_254_0_0_16: Refusal::LinkLocal =>
            ["169.254.0.0:31000", "169.254.169.254:31000", "169.254.255.255:31000"];
        refuses_multicast_224_0_0_0_4: Refusal::Multicast =>
            ["224.0.0.0:31000", "224.0.0.1:31000", "239.255.255.255:31000"];
        refuses_broadcast_255_255_255_255: Refusal::Broadcast => ["255.255.255.255:31000"];
        refuses_unspecified_0_0_0_0: Refusal::Unspecified => ["0.0.0.0:31000"];
        refuses_this_network_0_0_0_0_8: Refusal::ThisNetwork =>
            ["0.0.0.1:31000", "0.1.2.3:31000", "0.255.255.255:31000"];
        refuses_documentation_192_0_2_0_24: Refusal::Documentation =>
            ["192.0.2.0:31000", "192.0.2.1:31000", "192.0.2.255:31000"];
        refuses_documentation_198_51_100_0_24: Refusal::Documentation =>
            ["198.51.100.0:31000", "198.51.100.2:31000", "198.51.100.255:31000"];
        refuses_documentation_203_0_113_0_24: Refusal::Documentation =>
            ["203.0.113.0:31000", "203.0.113.7:31000", "203.0.113.255:31000"];
        refuses_benchmarking_198_18_0_0_15: Refusal::Benchmarking =>
            ["198.18.0.0:31000", "198.18.233.2:31000", "198.19.255.255:31000"];
        refuses_reserved_240_0_0_0_4: Refusal::Reserved =>
            ["240.0.0.0:31000", "250.1.2.3:31000", "255.255.255.254:31000"];
        refuses_protocol_assignments_192_0_0_0_24: Refusal::ProtocolAssignments =>
            ["192.0.0.0:31000", "192.0.0.170:31000", "192.0.0.255:31000"];
        refuses_ipv6_loopback: Refusal::Ipv6 => ["[::1]:31000"];
        refuses_ipv6_link_local: Refusal::Ipv6 => ["[fe80::1]:31000"];
        refuses_ipv6_unique_local: Refusal::Ipv6 => ["[fd00::1]:31000", "[fc00::1]:31000"];
        refuses_ipv6_global_unicast: Refusal::Ipv6 =>
            ["[2001:4860:4860::8888]:31000", "[2400:3200::1]:31000"];
        refuses_ipv4_mapped_ipv6: Refusal::Ipv6 =>
            ["[::ffff:127.0.0.1]:31000", "[::ffff:10.0.0.1]:31000", "[::ffff:1.1.1.1]:31000"];
        refuses_ipv6_unspecified_and_multicast: Refusal::Ipv6 => ["[::]:31000", "[ff02::1]:31000"];
        refuses_port_zero: Refusal::PortZero => ["1.1.1.1:0", "8.8.8.8:0", "[2001:4860::1]:0"];
    }

    #[test]
    fn accepts_real_public_ipv4_targets() {
        let public = [
            "1.1.1.1:443",
            "8.8.8.8:53",
            "114.114.114.114:31000",
            "223.5.5.5:31000",
        ];
        let _release = release_rules::on();
        for text in public {
            let target = addr(text);
            assert_eq!(check(target, &RELEASE), Ok(()), "{text}");
            assert!(check_peer_addr(Some(2), target, None).is_ok(), "{text}");
            assert!(check_udp_target(target).is_ok(), "{text}");
        }
        let ips: Vec<Ipv4Addr> = public
            .iter()
            .map(|text| match addr(text).ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => unreachable!(),
            })
            .collect();
        assert_eq!(udp_target_ips(&ips).unwrap(), ips);
    }

    #[test]
    fn udp_target_lists_keep_only_allowed_addresses_in_order() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        // Lab rules (unit tests) let private and documentation targets
        // through, not loopback.
        assert_eq!(
            udp_target_ips(&[ip("10.0.0.1"), ip("127.0.0.1"), ip("198.51.100.1")]).unwrap(),
            [ip("10.0.0.1"), ip("198.51.100.1")]
        );
        let _release = release_rules::on();
        let mixed = [
            ip("10.0.0.1"),
            ip("1.1.1.1"),
            ip("127.0.0.1"),
            ip("169.254.1.1"),
            ip("8.8.8.8"),
            ip("224.0.0.1"),
            ip("100.64.0.1"),
        ];
        assert_eq!(
            udp_target_ips(&mixed).unwrap(),
            [ip("1.1.1.1"), ip("8.8.8.8")]
        );
        let refused = [
            ip("192.168.1.1"),
            ip("127.0.0.1"),
            ip("169.254.1.1"),
            ip("239.1.1.1"),
            ip("255.255.255.255"),
            ip("100.64.0.1"),
        ];
        let error = udp_target_ips(&refused).unwrap_err();
        assert!(error.to_string().contains("no allowed target"), "{error}");
        assert!(udp_target_ips(&[]).is_err());
    }

    #[test]
    fn validate_keeps_the_family_check_and_refuses_hard_ranges_in_tests() {
        assert!(validate(addr("1.1.1.1:31000"), false).is_ok());
        assert!(validate(addr("1.1.1.1:31000"), true).is_err());
        assert!(validate(addr("[2001:4860::1]:31000"), false).is_err());
        assert!(validate(addr("[2001:4860::1]:31000"), true).is_err());
        // Unit tests run with the lab rules, so only the hard refusals apply.
        const { assert!(LAB_PRIVATE_ADDRS) };
        assert!(validate(addr("198.51.100.2:31000"), false).is_ok());
        for text in [
            "0.0.0.0:31000",
            "127.0.0.1:31000",
            "169.254.1.1:31000",
            "224.0.0.1:31000",
            "255.255.255.255:31000",
            "1.1.1.1:0",
        ] {
            assert!(validate(addr(text), false).is_err(), "{text}");
        }
    }

    #[test]
    fn peer_targets_follow_the_release_rules_switch_and_the_overlay() {
        let overlay = Some("1.2.3.4/24".parse().unwrap());
        // Unit tests run with the lab rules.
        assert!(check_peer_addr(Some(2), addr("10.0.0.5:31000"), None).is_ok());
        assert!(check_udp_target(addr("10.0.0.5:31000")).is_ok());
        {
            let _release = release_rules::on();
            assert!(check_peer_addr(Some(2), addr("10.0.0.5:31000"), None).is_err());
            assert!(check_udp_target(addr("10.0.0.5:31000")).is_err());
            assert!(udp_target_ips(&["10.0.0.5".parse().unwrap()]).is_err());
            assert!(check_peer_addr(Some(2), addr("1.2.3.9:31000"), None).is_ok());
            let error = check_peer_addr(Some(2), addr("1.2.3.9:31000"), overlay).unwrap_err();
            assert!(error.to_string().contains("virtual network"), "{error}");
            // `validate` keeps the build's rules.
            assert!(validate(addr("10.0.0.5:31000"), false).is_ok());
        }
        // Dropping the switch restores the lab rules, which let the overlay
        // through.
        assert!(check_peer_addr(Some(2), addr("10.0.0.5:31000"), None).is_ok());
        assert!(check_peer_addr(Some(2), addr("1.2.3.9:31000"), overlay).is_ok());
    }
}
