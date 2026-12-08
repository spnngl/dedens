//! Services, `EndpointSlices` and Namespaces (`core/v1`, `discovery/v1`) as k8s-openapi reads them, mapped: the fields
//! of the records of D221 typed, names checked as RFC 1123 §2.1 labels the way Kubernetes writes them, an object
//! failing a check refused whole and an endpoint or a port of a slice failing one dropped alone (D223).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

use dedens_kubernetes::{
    Endpoint, EndpointSlice, Endpoints, Invalid, Items, Label, Namespace, Protocol, Refusal,
    Service, ServiceKind,
};
use dedens_testkit::kubernetes::{MINORS, Request};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::WatchEvent;

use crate::util::{List, Mapped, body, body_of, replace};

/// Every object of every capture of every minor, a list's items and a watch's, maps: none is refused, nothing of a
/// slice is dropped. The captures that are no objects' are the failures (`Status`) and the API's discovery document.
#[test]
fn every_object_of_every_capture_maps() {
    let mut objects = 0;
    for minor in MINORS {
        for capture in Request::all(minor) {
            let (_, path) = capture
                .request
                .split_once(' ')
                .expect("a method and a path");
            let (path, query) = path.split_once('?').unwrap_or((path, ""));
            if capture.status != 200 || path.ends_with("/discovery.k8s.io/v1") {
                continue;
            }
            let watch = query.split('&').any(|pair| pair == "watch=true");
            let at = format!("{minor} {}", capture.name);
            objects += match path.rsplit('/').next() {
                Some("services") => mapped::<Service>(&capture.body, watch).map(|s| s.len()),
                Some("endpointslices") => {
                    mapped::<EndpointSlice>(&capture.body, watch).map(|slices| {
                        assert!(slices.iter().all(|s| s.dropped().is_empty()), "{at}");
                        slices.len()
                    })
                }
                Some("namespaces") => mapped::<Namespace>(&capture.body, watch).map(|n| n.len()),
                _ => panic!("{at}: a capture of no known path"),
            }
            .unwrap_or_else(|e| panic!("{at}: {e}"));
        }
    }
    assert!(objects > 100, "{objects} objects");
}

/// The objects of a list `body`, or of each line of a watch `body` that holds one; the first text k8s-openapi does
/// not read or object refused, as an error.
fn mapped<T: Mapped>(body: &[u8], watch: bool) -> Result<Vec<T>, String> {
    let objects: Vec<T::Api> = if watch {
        let mut objects = Vec::new();
        for line in body
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            match serde_json::from_slice(line).map_err(|e| e.to_string())? {
                WatchEvent::Added(object)
                | WatchEvent::Modified(object)
                | WatchEvent::Deleted(object) => objects.push(object),
                WatchEvent::Bookmark { .. }
                | WatchEvent::ErrorStatus(_)
                | WatchEvent::ErrorOther(_) => {}
            }
        }
        objects
    } else {
        serde_json::from_slice::<k8s_openapi::List<T::Api>>(body)
            .map_err(|e| e.to_string())?
            .items
    };
    objects
        .iter()
        .map(|object| T::try_from(object).map_err(|refusal| refusal.to_string()))
        .collect()
}

/// The objects of the list capture `name`, each refused one failing the test.
#[track_caller]
fn items<T: Mapped>(name: &str) -> Vec<T> {
    let list = List::<T>::parse(&body(name)).expect("a list");
    assert_eq!(list.refused(), [], "{name}");
    list.items().to_vec()
}

/// The list capture `name` with `from`, found once, replaced by `to`.
#[track_caller]
fn changed<T: Mapped>(name: &str, from: &str, to: &str) -> List<T> {
    List::parse(&replace(&body(name), from, to)).expect("a list")
}

/// The one refusal of the list capture `name` changed as [`changed`].
#[track_caller]
fn refused<T: Mapped>(name: &str, from: &str, to: &str) -> Refusal {
    let list = changed::<T>(name, from, to);
    assert_eq!(list.refused().len(), 1, "{to}");
    list.refused().first().cloned().expect("a refusal")
}

#[expect(
    clippy::panic,
    reason = "a test helper: a missing object is the failure"
)]
#[track_caller]
fn service(services: &[Service], key: &str) -> Service {
    services
        .iter()
        .find(|s| format!("{}/{}", s.namespace(), s.name()) == key)
        .unwrap_or_else(|| panic!("the service {key}"))
        .clone()
}

#[expect(
    clippy::panic,
    reason = "a test helper: a missing object is the failure"
)]
#[track_caller]
fn slice(name: &str) -> EndpointSlice {
    items::<EndpointSlice>("endpointslices")
        .into_iter()
        .find(|s| s.name() == name)
        .unwrap_or_else(|| panic!("the slice {name}"))
}

fn v4(address: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(address))
}

#[test]
fn services_of_every_kind_are_typed() {
    let services: Vec<Service> = items("services");
    let ipv6: Ipv6Addr = "fd00:10:96::f636".parse().expect("an address");
    assert_eq!(
        service(&services, "labelled/dual-stack").kind(),
        &ServiceKind::Cluster(vec![v4([10, 96, 114, 135]), IpAddr::V6(ipv6)])
    );
    let dns = service(&services, "kube-system/kube-dns");
    assert_eq!(dns.kind(), &ServiceKind::Cluster(vec![v4([10, 96, 0, 10])]));
    let ports: Vec<_> = dns
        .ports()
        .iter()
        .map(|p| {
            (
                p.name().map(ToString::to_string),
                p.protocol(),
                p.number().get(),
            )
        })
        .collect();
    assert_eq!(
        ports,
        [
            (Some("dns".to_owned()), Protocol::Udp, 53),
            (Some("dns-tcp".to_owned()), Protocol::Tcp, 53),
            (Some("metrics".to_owned()), Protocol::Tcp, 9153),
        ]
    );
    assert_eq!(
        service(&services, "labelled/db").kind(),
        &ServiceKind::Headless
    );
    let ServiceKind::External(external) =
        service(&services, "labelled/external-name").kind().clone()
    else {
        panic!("an ExternalName service");
    };
    assert_eq!(external.to_string(), "example.com.");
    let unnamed = service(&services, "labelled/unnamed-port");
    let port = unnamed.ports().first().expect("a port");
    assert_eq!((port.name(), port.number().get()), (None, 8080));
}

#[test]
fn an_external_name_that_is_an_address_is_an_address_not_a_name() {
    // D221 publishes nothing for it, where a name is a CNAME: told apart here, so that step 06 cannot make a CNAME of
    // an address.
    let services: Vec<Service> = items("services");
    assert_eq!(
        service(&services, "labelled/external-name-address").kind(),
        &ServiceKind::ExternalAddress(v4([192, 0, 2, 1]))
    );
}

#[test]
fn endpoints_keep_readiness_absent_as_ready_and_hostnames() {
    let manual = slice("manual-ipv4");
    assert_eq!(
        manual.service().map(ToString::to_string).as_deref(),
        Some("manual")
    );
    let Endpoints::Ipv4(endpoints) = manual.endpoints() else {
        panic!("an IPv4 slice");
    };
    let seen: Vec<_> = endpoints
        .iter()
        .map(|e| {
            (
                e.addresses().to_vec(),
                e.ready(),
                e.hostname().map(ToString::to_string),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                vec![Ipv4Addr::new(192, 0, 2, 10)],
                true,
                Some("manual-a".to_owned())
            ),
            // `conditions.ready` absent: ready.
            (vec![Ipv4Addr::new(192, 0, 2, 11)], true, None),
            (vec![Ipv4Addr::new(192, 0, 2, 12)], false, None),
        ]
    );
}

#[test]
fn a_fqdn_slice_is_parsed() {
    // What dedens publishes for it is step 06's (docs/TODECIDE.md, "FQDN `EndpointSlices`").
    let fqdn = slice("manual-fqdn");
    let Endpoints::Fqdn(endpoints) = fqdn.endpoints() else {
        panic!("an FQDN slice");
    };
    let names: Vec<String> = endpoints
        .iter()
        .flat_map(|e| e.addresses().iter().map(ToString::to_string))
        .collect();
    assert_eq!(names, ["backend.example.com."]);
    let port = fqdn.ports().first().expect("a port");
    assert_eq!(
        (
            port.name().map(Label::as_str),
            port.protocol(),
            port.number().map(NonZeroU16::get)
        ),
        (Some("http"), Protocol::Tcp, Some(8080))
    );
}

/// An address of an FQDN slice is a name of labels of 63 bytes at most and 255 octets on the wire at most, as an
/// `ExternalName` is: past either the endpoint is dropped alone.
#[test]
fn an_fqdn_address_that_is_no_name_drops_its_endpoint() {
    let from = "\"addresses\":[\"backend.example.com\"]";
    let label_of_64 = format!("{}.com", "a".repeat(64));
    let name_of_256_octets = name_of_labels(62);
    let name_of_301_octets = vec!["a".repeat(59); 5].join(".");
    for name in [&label_of_64, &name_of_256_octets, &name_of_301_octets] {
        let to = format!("\"addresses\":[\"{name}\"]");
        let list = changed::<EndpointSlice>("endpointslices", from, &to);
        assert_eq!(list.refused(), [], "{name}");
        let fqdn = list
            .items()
            .iter()
            .find(|s| s.name() == "manual-fqdn")
            .expect("the slice");
        assert_eq!(fqdn.dropped(), [Invalid::Address], "{name}");
        assert!(matches!(fqdn.endpoints(), Endpoints::Fqdn(e) if e.is_empty()));
    }
    let name_of_255_octets = name_of_labels(61);
    let to = format!("\"addresses\":[\"{name_of_255_octets}\"]");
    let list = changed::<EndpointSlice>("endpointslices", from, &to);
    let fqdn = list
        .items()
        .iter()
        .find(|s| s.name() == "manual-fqdn")
        .expect("the slice");
    assert_eq!(fqdn.dropped(), []);
    assert!(matches!(fqdn.endpoints(), Endpoints::Fqdn(e) if e.len() == 1));
}

#[test]
fn the_endpoints_of_a_headless_service_have_hostnames() {
    let slices: Vec<EndpointSlice> = items("endpointslices-db");
    let mut hostnames: Vec<String> = slices
        .iter()
        .filter_map(|s| match s.endpoints() {
            Endpoints::Ipv4(endpoints) => Some(endpoints),
            _ => None,
        })
        .flatten()
        .filter_map(|e| e.hostname().map(ToString::to_string))
        .collect();
    hostnames.sort();
    assert_eq!(hostnames, ["db-0", "db-1"]);
}

#[test]
fn namespaces_are_typed() {
    let namespaces: Vec<Namespace> = items("namespaces");
    let names: Vec<&str> = namespaces.iter().map(|n| n.name().as_str()).collect();
    for name in ["default", "kube-system", "labelled", "plain"] {
        assert!(names.contains(&name), "{name} in {names:?}");
    }
}

// --- RFC 1123 §2.1 ---

#[test]
fn rfc1123_s2_1_a_name_of_63_bytes_is_kept_and_of_64_refused() {
    let long = "a".repeat(63);
    let list = changed::<Service>(
        "services",
        "\"name\":\"web\"",
        &format!("\"name\":\"{long}\""),
    );
    assert!(list.items().iter().any(|s| s.name().as_str() == long));
    let longer = format!("\"name\":\"{long}a\"");
    let refusal = refused::<Service>("services", "\"name\":\"web\"", &longer);
    assert_eq!(refusal.reason(), Invalid::Name);
    assert_eq!(refusal.name(), Some(&longer[8..longer.len() - 1]));
}

#[test]
fn rfc1123_s2_1_a_name_with_capitals_or_a_dash_at_an_end_is_refused() {
    for name in ["Web", "-web", "web-", "w.b", ""] {
        let to = format!("\"name\":\"{name}\"");
        let refusal = refused::<Service>("services", "\"name\":\"web\"", &to);
        assert_eq!(refusal.reason(), Invalid::Name, "{name:?}");
    }
    let refusal = refused::<Service>(
        "services",
        "\"namespace\":\"plain\"",
        "\"namespace\":\"Plain\"",
    );
    assert_eq!(refusal.reason(), Invalid::Namespace);
}

/// A name of labels of 63 bytes at most, the last `last` bytes long: 253 bytes of text with `last` 61, the longest a
/// name of 255 octets on the wire is, and one more byte past it.
fn name_of_labels(last: usize) -> String {
    let label = "a".repeat(63);
    format!("{label}.{label}.{label}.{}", "a".repeat(last))
}

#[test]
fn rfc1123_s2_1_an_external_name_not_of_labels_is_refused() {
    // A hostname that is no label drops its endpoint, tested apart.
    let from = "\"externalName\":\"example.com\"";
    let label_of_64 = format!("{}.com", "a".repeat(64));
    let name_of_256_octets = name_of_labels(62);
    for name in [
        "exa_mple.com",
        "example..com",
        "",
        &label_of_64,
        &name_of_256_octets,
    ] {
        let to = format!("\"externalName\":\"{name}\"");
        let refusal = refused::<Service>("services", from, &to);
        assert_eq!(refusal.reason(), Invalid::ExternalName, "{name:?}");
    }
    let name_of_255_octets = name_of_labels(61);
    for kept in ["example.com.", &name_of_255_octets] {
        let to = format!("\"externalName\":\"{kept}\"");
        let list = changed::<Service>("services", from, &to);
        assert_eq!(list.refused(), [], "{kept:?} is allowed");
    }
}

// --- the checks of `discovery/v1` and `core/v1` ---

#[test]
fn an_unknown_address_type_refuses_the_slice_whole() {
    let from = "\"addressType\":\"IPv4\",\"endpoints\":[{\"addresses\":[\"192.0.2.10\"]";
    let to = "\"addressType\":\"IPv5\",\"endpoints\":[{\"addresses\":[\"192.0.2.10\"]";
    let refusal = refused::<EndpointSlice>("endpointslices", from, to);
    assert_eq!(
        (refusal.namespace(), refusal.name(), refusal.reason()),
        (Some("labelled"), Some("manual-ipv4"), Invalid::AddressType)
    );
    assert_eq!(
        refusal.to_string(),
        "labelled/manual-ipv4: unknown address type"
    );
}

/// The `EndpointSlice` `name` of the list `bytes`, with the others of it and the refusals counted.
#[track_caller]
fn slice_of(bytes: &[u8], name: &str) -> EndpointSlice {
    let list = List::<EndpointSlice>::parse(bytes).expect("a list");
    assert_eq!(list.refused(), [], "no slice is refused");
    list.items()
        .iter()
        .find(|s| s.name() == name)
        .expect("the slice")
        .clone()
}

/// The addresses of the IPv4 `slice`, in order; none for a slice of another type.
fn addresses(slice: &EndpointSlice) -> Vec<Ipv4Addr> {
    let Endpoints::Ipv4(endpoints) = slice.endpoints() else {
        return Vec::new();
    };
    endpoints
        .iter()
        .flat_map(|e| e.addresses().iter().copied())
        .collect()
}

/// An address its slice's type does not read strictly drops its endpoint alone, counted, the rest kept: an IPv6
/// address in an IPv4 slice, as well as the two the API accepts before Kubernetes 1.36 and `ip.go` calls ambiguous: an
/// octet with a leading zero (`libc` reads it as octal) and IPv4-mapped text. A 1.35 capture changed: the bytes of the
/// address are substituted.
#[test]
fn an_address_not_strictly_of_the_slices_type_drops_its_endpoint_alone() {
    let kept = [Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 12)];
    for (minor, text) in [
        ("1.37", "2001:db8::10"),
        ("1.35", "010.0.0.1"),
        ("1.35", "::ffff:10.0.0.1"),
        ("1.35", "10.0.0"),
    ] {
        let bytes = replace(
            &body_of(minor, "endpointslices"),
            "\"192.0.2.10\"",
            &format!("\"{text}\""),
        );
        let manual = slice_of(&bytes, "manual-ipv4");
        assert_eq!(addresses(&manual), kept, "{text}");
        assert_eq!(manual.dropped(), [Invalid::Address], "{text}");
        assert_eq!(manual.ports().len(), 1, "{text}: its port is kept");
        let others = slice_of(&bytes, "manual-ipv6");
        assert_eq!(others.dropped(), [], "{text}: another slice is untouched");
    }
    // A mapped address is no more an IPv6 slice's: the API's `IsValidIP` refuses it.
    let bytes = replace(
        &body_of("1.35", "endpointslices"),
        "\"2001:db8::10\"",
        "\"::ffff:10.0.0.1\"",
    );
    let manual = slice_of(&bytes, "manual-ipv6");
    assert_eq!(manual.dropped(), [Invalid::Address]);
    assert!(matches!(manual.endpoints(), Endpoints::Ipv6(e) if e.is_empty()));
}

/// An endpoint with one bad address among its good ones is dropped whole: its addresses are one pod's.
#[test]
fn an_endpoint_with_one_bad_address_among_its_good_ones_is_dropped_whole() {
    let bytes = replace(
        &body("endpointslices"),
        "\"addresses\":[\"192.0.2.10\"]",
        "\"addresses\":[\"192.0.2.10\",\"010.0.0.1\"]",
    );
    let manual = slice_of(&bytes, "manual-ipv4");
    assert_eq!(manual.dropped(), [Invalid::Address]);
    assert_eq!(
        addresses(&manual),
        [Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 12)],
        "the good address of the dropped endpoint went with it"
    );
}

/// A hostname that is no label drops its endpoint alone, the others of the slice and its ports kept.
#[test]
fn an_endpoint_with_a_bad_hostname_is_dropped_alone() {
    let bytes = replace(
        &body("endpointslices"),
        "\"hostname\":\"manual-a\"",
        "\"hostname\":\"Manual-A\"",
    );
    let manual = slice_of(&bytes, "manual-ipv4");
    assert_eq!(manual.dropped(), [Invalid::Hostname]);
    assert_eq!(addresses(&manual).len(), 2);
}

/// An address the API refuses for an endpoint (`ValidateEndpointIP`) drops its endpoint alone, whichever family: the
/// unspecified address, loopback, link-local and link-local multicast, and the neighbours of each range kept. A 1.35
/// capture changed.
#[test]
fn an_address_the_api_refuses_for_an_endpoint_drops_its_endpoint_alone() {
    let bytes = body_of("1.35", "endpointslices");
    for (from, manual, refused, kept) in [
        (
            "192.0.2.10",
            "manual-ipv4",
            [
                "0.0.0.0",
                "127.0.0.1",
                "127.255.255.254",
                "169.254.1.1",
                "224.0.0.1",
            ],
            [
                "126.255.255.255",
                "128.0.0.1",
                "169.253.0.1",
                "169.255.0.1",
                "224.0.1.1",
            ],
        ),
        (
            "2001:db8::10",
            "manual-ipv6",
            ["::", "::1", "fe80::1", "febf::1", "ff02::1"],
            ["::2", "fec0::1", "ff03::1", "ff05::1", "2001:db8::10"],
        ),
    ] {
        let from = format!("\"{from}\"");
        for text in refused {
            let slice = slice_of(&replace(&bytes, &from, &format!("\"{text}\"")), manual);
            assert_eq!(slice.dropped(), [Invalid::Address], "{text}");
        }
        for text in kept {
            let slice = slice_of(&replace(&bytes, &from, &format!("\"{text}\"")), manual);
            assert_eq!(slice.dropped(), [], "{text}");
        }
    }
    // The mapped form of an address of the range is no more one: `IsValidIP` and the strict text.
    let slice = slice_of(
        &replace(&bytes, "\"192.0.2.10\"", "\"::ffff:127.0.0.1\""),
        "manual-ipv4",
    );
    assert_eq!(slice.dropped(), [Invalid::Address]);
}

/// An address of an FQDN slice is a name of two labels at least (`IsFullyQualifiedDomainName`), a trailing dot not
/// counting: `backend` and `backend.` drop their endpoint, `a.b` and `a.b.` are kept.
#[test]
fn an_fqdn_address_of_one_label_drops_its_endpoint() {
    let from = "\"addresses\":[\"backend.example.com\"]";
    for (name, dropped) in [
        ("backend", &[Invalid::Address][..]),
        ("backend.", &[Invalid::Address]),
        ("a.b", &[]),
        ("a.b.", &[]),
    ] {
        let to = format!("\"addresses\":[\"{name}\"]");
        let list = changed::<EndpointSlice>("endpointslices", from, &to);
        let fqdn = list
            .items()
            .iter()
            .find(|s| s.name() == "manual-fqdn")
            .expect("the slice");
        assert_eq!(fqdn.dropped(), dropped, "{name}");
    }
}

/// A port of a slice is checked here, the API checking only its name, protocol and uniqueness: `port: 0` is valid
/// there. Dropped alone, the other port of the slice and its endpoints kept. A 1.35 capture changed.
#[test]
fn a_slice_port_outside_1_to_65535_is_dropped_alone() {
    for port in ["0", "65536", "-1"] {
        let bytes = replace(
            &body_of("1.35", "endpointslices"),
            "\"port\":5300",
            &format!("\"port\":{port}"),
        );
        let list = List::<EndpointSlice>::parse(&bytes).expect("a list");
        assert_eq!(list.refused(), [], "{port}");
        let named = list
            .items()
            .iter()
            .find(|s| s.name().starts_with("named-ports-"))
            .expect("the slice");
        assert_eq!(named.dropped(), [Invalid::Port], "{port}");
        assert_eq!(named.ports().len(), 1, "{port}: the other port is kept");
        assert_eq!(addresses(named).len(), 2, "{port}: the endpoints are kept");
    }
}

/// SCTP is a protocol of a slice's port, and one absent is TCP, as the API defaults it. A 1.35 capture changed.
#[test]
fn a_slice_port_may_be_sctp_and_has_tcp_for_none() {
    let from = "\"name\":\"dns\",\"protocol\":\"UDP\",\"port\":5300";
    for (to, protocol) in [
        (
            "\"name\":\"dns\",\"protocol\":\"SCTP\",\"port\":5300",
            Protocol::Sctp,
        ),
        ("\"name\":\"dns\",\"port\":5300", Protocol::Tcp),
        (
            "\"name\":\"dns\",\"protocol\":null,\"port\":5300",
            Protocol::Tcp,
        ),
    ] {
        let bytes = replace(&body_of("1.35", "endpointslices"), from, to);
        let list = List::<EndpointSlice>::parse(&bytes).expect("a list");
        let named = list
            .items()
            .iter()
            .find(|s| s.name().starts_with("named-ports-"))
            .expect("the slice");
        assert_eq!(named.dropped(), [], "{to}");
        let seen: Vec<_> = named
            .ports()
            .iter()
            .map(|p| {
                (
                    p.name().map(Label::as_str),
                    p.protocol(),
                    p.number().map(NonZeroU16::get),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (Some("http"), Protocol::Tcp, Some(8080)),
                (Some("dns"), protocol, Some(5300))
            ],
            "{to}"
        );
    }
}

/// A port name that is no label, or a protocol of none of the three, drops the port alone.
#[test]
fn a_slice_port_with_a_bad_name_or_protocol_is_dropped_alone() {
    for (from, to, why) in [
        (
            "\"name\":\"dns\",\"protocol\":\"UDP\",\"port\":5300",
            "\"name\":\"DNS\",\"protocol\":\"UDP\",\"port\":5300",
            Invalid::PortName,
        ),
        (
            "\"name\":\"dns\",\"protocol\":\"UDP\",\"port\":5300",
            "\"name\":\"dns\",\"protocol\":\"QUIC\",\"port\":5300",
            Invalid::Protocol,
        ),
    ] {
        let list = changed::<EndpointSlice>("endpointslices", from, to);
        assert_eq!(list.refused(), [], "{to}");
        let dropped: Vec<_> = list
            .items()
            .iter()
            .flat_map(|s| s.dropped().iter().copied())
            .collect();
        assert_eq!(dropped, [why], "{to}");
    }
}

/// A slice whose `addressType` is absent or `null`, a required field k8s-openapi reads as `""`, is refused whole.
#[test]
fn an_absent_address_type_refuses_the_slice() {
    let from = "\"addressType\":\"IPv4\",\"endpoints\":[{\"addresses\":[\"192.0.2.10\"]";
    let rest = "\"endpoints\":[{\"addresses\":[\"192.0.2.10\"]";
    for to in [rest.to_owned(), format!("\"addressType\":null,{rest}")] {
        let refusal = refused::<EndpointSlice>("endpointslices", from, &to);
        assert_eq!(
            (refusal.name(), refusal.reason()),
            (Some("manual-ipv4"), Invalid::AddressType),
            "{to}"
        );
    }
}

/// The labels of `manual-ipv4` and what follows them: enough of the slice for the text to be found once.
const LABELS_OF_MANUAL_IPV4: &str = r#""labels":{"kubernetes.io/service-name":"manual"},"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"addressType\":\"IPv4\""#;

/// [`LABELS_OF_MANUAL_IPV4`] with `labels` for the labels' value.
fn with_labels(labels: &str) -> String {
    let (_, rest) = LABELS_OF_MANUAL_IPV4
        .split_once("},")
        .expect("the labels end");
    format!("\"labels\":{labels},{rest}")
}

/// A slice whose `kubernetes.io/service-name` is no label is refused whole: it belongs to no Service. The label is the
/// only one read, and a `null` for the labels is none.
#[test]
fn a_service_name_label_that_is_no_label_refuses_the_slice() {
    let refusal = refused::<EndpointSlice>(
        "endpointslices",
        LABELS_OF_MANUAL_IPV4,
        &with_labels(r#"{"kubernetes.io/service-name":"Manual"}"#),
    );
    assert_eq!(
        (refusal.name(), refusal.reason()),
        (Some("manual-ipv4"), Invalid::ServiceName)
    );
    let list = changed::<EndpointSlice>(
        "endpointslices",
        LABELS_OF_MANUAL_IPV4,
        &with_labels("null"),
    );
    assert_eq!(list.refused(), []);
    let manual = list.items().iter().find(|s| s.name() == "manual-ipv4");
    assert_eq!(manual.map(EndpointSlice::service), Some(None));
}

/// The last of a repeated `kubernetes.io/service-name` key wins, as k8s-openapi's map of labels keeps it and the API's
/// own decoder does (the API never writes one): the first is not looked at.
#[test]
fn the_last_of_a_repeated_service_name_wins() {
    let key = r#""kubernetes.io/service-name""#;
    let overridden = with_labels(&format!(r#"{{{key}:"Bad",{key}:"manual"}}"#));
    let list = changed::<EndpointSlice>("endpointslices", LABELS_OF_MANUAL_IPV4, &overridden);
    assert_eq!(list.refused(), []);
    let manual = list.items().iter().find(|s| s.name() == "manual-ipv4");
    assert_eq!(
        manual.and_then(EndpointSlice::service).map(Label::as_str),
        Some("manual")
    );
    let spoiled = with_labels(&format!(r#"{{{key}:"manual",{key}:"Bad"}}"#));
    let refusal = refused::<EndpointSlice>("endpointslices", LABELS_OF_MANUAL_IPV4, &spoiled);
    assert_eq!(refusal.reason(), Invalid::ServiceName);
}

/// `null` where the API server omits: `conditions`, `ready` and `hostname` are as absent (the lists, below).
#[test]
fn explicit_nulls_are_absent_fields() {
    for (from, to) in [
        ("\"conditions\":{\"ready\":false}", "\"conditions\":null"),
        (
            "\"conditions\":{\"ready\":false}",
            "\"conditions\":{\"ready\":null}",
        ),
    ] {
        let list = changed::<EndpointSlice>("endpointslices", from, to);
        assert_eq!(list.refused(), [], "{to}");
        let manual = list.items().iter().find(|s| s.name() == "manual-ipv4");
        let Some(Endpoints::Ipv4(endpoints)) = manual.map(EndpointSlice::endpoints) else {
            panic!("the slice");
        };
        assert!(
            endpoints.iter().all(Endpoint::ready),
            "{to}: absent is ready"
        );
    }
    let list = changed::<EndpointSlice>(
        "endpointslices",
        "\"hostname\":\"manual-a\"",
        "\"hostname\":null",
    );
    assert_eq!(list.refused(), []);
    let Some(Endpoints::Ipv4(endpoints)) = list
        .items()
        .iter()
        .find(|s| s.name() == "manual-ipv4")
        .map(EndpointSlice::endpoints)
    else {
        panic!("the slice");
    };
    assert!(endpoints.iter().all(|e| e.hostname().is_none()));
}

/// A list k8s-openapi types `Vec` or `Option<Vec>` is read the same: the `Option` shape is `endpoints` from 1.36, which
/// the build for 1.35 does not reach through a capture.
#[test]
fn a_list_of_either_shape_is_read_through_items() {
    let items = |list: &dyn Items<u8>| list.items().to_vec();
    assert_eq!(items(&vec![1, 2]), [1, 2]);
    assert_eq!(items(&Some(vec![1, 2])), [1, 2]);
    assert_eq!(items(&None::<Vec<u8>>), Vec::<u8>::new());
}

/// `null` for a list of a slice is an empty list: the slice is read, nothing is dropped; an endpoint whose `addresses`
/// is `null` has none, which the API refuses: the endpoint is dropped. In 1.36 and after k8s-openapi types `endpoints`
/// `Option<Vec<_>>`, so the `null` is `None` there: both shapes are read (`just check` runs this for each minor).
#[test]
fn null_lists_of_a_slice_are_empty() {
    let endpoints = r#"[{"addresses":["backend.example.com"],"conditions":{"ready":true}}]"#;
    let ports = r#"[{"name":"http","protocol":"TCP","port":8080}]"#;
    // The body of the FQDN slice after its `addressType`: the only place of the capture with these three lists.
    let from = format!(r#""addressType":"FQDN","endpoints":{endpoints},"ports":{ports}"#);
    let with = |endpoints: &str, ports: &str| {
        format!(r#""addressType":"FQDN","endpoints":{endpoints},"ports":{ports}"#)
    };
    let no_addresses = r#"[{"addresses":null,"conditions":{"ready":true}}]"#;
    let empty_addresses = r#"[{"addresses":[],"conditions":{"ready":true}}]"#;
    // What is left of the slice: its endpoints, the addresses of the first, its ports, what was dropped.
    for (to, (found, addressed, ported, dropped)) in [
        (with("null", ports), (0, 0, 1, &[][..])),
        (with(endpoints, "null"), (1, 1, 0, &[])),
        (with(no_addresses, ports), (0, 0, 1, &[Invalid::Address])),
        (with(empty_addresses, ports), (0, 0, 1, &[Invalid::Address])),
    ] {
        let list = changed::<EndpointSlice>("endpointslices", &from, &to);
        assert_eq!(list.refused(), [], "{to}");
        let fqdn = list
            .items()
            .iter()
            .find(|s| s.name() == "manual-fqdn")
            .expect("the slice");
        let Endpoints::Fqdn(endpoints) = fqdn.endpoints() else {
            panic!("an FQDN slice");
        };
        let addresses: usize = endpoints.iter().map(|e| e.addresses().len()).sum();
        assert_eq!(
            (endpoints.len(), addresses, fqdn.ports().len()),
            (found, addressed, ported),
            "{to}"
        );
        assert_eq!(fqdn.dropped(), dropped, "{to}");
    }
}

/// `null` for a Service's `spec` is an absent one: no `clusterIPs`, so the Service is refused as one without.
#[test]
fn a_null_spec_is_an_absent_spec() {
    let from = "\"spec\":{\"type\":\"ExternalName\",\"sessionAffinity\":\"None\",\"externalName\":\"example.com\"}";
    let refusal = refused::<Service>("services", from, "\"spec\":null");
    assert_eq!(refusal.reason(), Invalid::ClusterIp);
    assert_eq!(refusal.name(), Some("external-name"));
}

#[test]
fn a_port_outside_1_to_65535_or_of_another_protocol_is_refused() {
    for (port, kept) in [
        ("0", false),
        ("1", true),
        ("65535", true),
        ("65536", false),
        ("-1", false),
    ] {
        let list = changed::<Service>("services", "\"port\":5432", &format!("\"port\":{port}"));
        let reasons: Vec<Invalid> = list.refused().iter().map(Refusal::reason).collect();
        let expected: &[Invalid] = if kept { &[] } else { &[Invalid::Port] };
        assert_eq!(reasons, expected, "{port}");
    }
    let refusal = refused::<Service>(
        "services",
        "\"protocol\":\"UDP\",\"port\":8125",
        "\"protocol\":\"QUIC\",\"port\":8125",
    );
    assert_eq!(refusal.reason(), Invalid::Protocol);
}

#[test]
fn cluster_ips_are_addresses_or_none_alone() {
    let from = "\"clusterIPs\":[\"10.96.70.103\"],\"type\":\"ClusterIP\"";
    for to in ["[\"None\",\"10.96.70.103\"]", "[\"10.96.70\"]"] {
        let to = format!("\"clusterIPs\":{to},\"type\":\"ClusterIP\"");
        let refusal = refused::<Service>("services", from, &to);
        assert_eq!(refusal.reason(), Invalid::ClusterIp, "{to}");
    }
    // Without `clusterIPs`, as before Kubernetes 1.20: `clusterIP` alone (CoreDNS `ToService`).
    for to in [
        "\"type\":\"ClusterIP\"",
        "\"clusterIPs\":[],\"type\":\"ClusterIP\"",
    ] {
        let list = changed::<Service>("services", from, to);
        let web = service(list.items(), "plain/web");
        assert_eq!(
            web.kind(),
            &ServiceKind::Cluster(vec![v4([10, 96, 70, 103])]),
            "{to}"
        );
    }
    // A type the API may add is read by its `clusterIPs`, as `CoreDNS` does.
    let to = "\"clusterIPs\":[\"10.96.70.103\"],\"type\":\"Tunnel\"";
    let list = changed::<Service>("services", from, to);
    let web = service(list.items(), "plain/web");
    assert_eq!(
        web.kind(),
        &ServiceKind::Cluster(vec![v4([10, 96, 70, 103])])
    );
}

/// A `clusterIP` the API accepts before Kubernetes 1.36 as sloppy text (an octal octet, IPv4-mapped text) is no address
/// here: the Service is refused whole, having nothing else to be named by. A 1.35 capture changed.
#[test]
fn a_sloppy_cluster_ip_refuses_the_service() {
    let from = "\"clusterIPs\":[\"10.96.0.1\"],\"type\":\"ClusterIP\"";
    for ip in ["010.96.0.1", "::ffff:10.96.0.1"] {
        let to = format!("\"clusterIPs\":[\"{ip}\"],\"type\":\"ClusterIP\"");
        let list = List::<Service>::parse(&replace(&body_of("1.35", "services"), from, &to))
            .expect("a list");
        let reasons: Vec<_> = list.refused().iter().map(Refusal::reason).collect();
        assert_eq!(reasons, [Invalid::ClusterIp], "{ip}");
    }
}

/// A Service port whose `port` is absent, a required field k8s-openapi reads as `0`, refuses the Service.
#[test]
fn an_absent_service_port_number_refuses_the_service() {
    let refusal = refused::<Service>("services", "\"port\":5432,", "");
    assert_eq!(refusal.reason(), Invalid::Port);
}

/// Each check has its own label for a metric, one word of lowercase letters and `_`, not `Display`'s sentence.
#[test]
fn each_check_names_a_metric_label() {
    let labels = [
        (Invalid::Name, "name"),
        (Invalid::Namespace, "namespace"),
        (Invalid::ClusterIp, "cluster_ip"),
        (Invalid::ExternalName, "external_name"),
        (Invalid::Port, "port"),
        (Invalid::PortName, "port_name"),
        (Invalid::Protocol, "protocol"),
        (Invalid::AddressType, "address_type"),
        (Invalid::Address, "address"),
        (Invalid::Hostname, "hostname"),
        (Invalid::ServiceName, "service_name"),
    ];
    for (invalid, label) in labels {
        assert_eq!(invalid.as_str(), label);
    }
}

/// A refusal is one line whatever the object's name: escaped and cut, the name being unchecked.
#[test]
fn a_refusal_shows_a_name_escaped_and_cut() {
    let name = format!("a\nb{}", "c".repeat(400));
    let to = format!("\"name\":\"{}\"", name.replace('\n', "\\n"));
    let refusal = refused::<Service>("services", "\"name\":\"web\"", &to);
    let shown = refusal.to_string();
    assert!(shown.starts_with("plain/a\\nbccc"), "{shown}");
    assert!(shown.ends_with("…: name not a label"), "{shown}");
    assert!(shown.len() < 253 + 40, "{} bytes", shown.len());
    assert_eq!(
        refusal.name(),
        Some(name.as_str()),
        "as written, unshortened"
    );
}

/// A Namespace is refused whole for a name that is no label.
#[test]
fn a_namespace_that_is_no_label_is_refused() {
    let from = "\"name\":\"plain\",";
    let refusal = refused::<Namespace>("namespaces", from, "\"name\":\"Plain\",");
    assert_eq!(
        (refusal.namespace(), refusal.name(), refusal.reason()),
        (None, Some("Plain"), Invalid::Name)
    );
    // No namespace to show: the name stands alone, not behind a `/`.
    assert_eq!(refusal.to_string(), "Plain: name not a label");
}
