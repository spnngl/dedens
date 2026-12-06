//! Services, `EndpointSlices` and Namespaces (`core/v1`, `discovery/v1`): the fields of the records of D221 typed, names
//! checked as RFC 1123 §2.1 labels the way Kubernetes writes them, an object failing a check refused whole.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

use dedens_kubernetes::{
    EndpointSlice, Endpoints, Invalid, Label, List, ListError, Namespace, Object, Protocol,
    Refusal, ResourceVersion, Service, ServiceKind,
};

use crate::util::{body, replace};

/// The objects of the list capture `name`, each refused one failing the test.
#[track_caller]
fn items<T: Object + Clone>(name: &str) -> Vec<T> {
    let list = List::<T>::parse(&body(name)).expect("a list");
    assert_eq!(list.refused(), [], "{name}");
    list.items().to_vec()
}

/// The list capture `name` with `from`, found once, replaced by `to`.
#[track_caller]
fn changed<T: Object>(name: &str, from: &str, to: &str) -> List<T> {
    List::parse(&replace(&body(name), from, to)).expect("a list")
}

/// The one refusal of the list capture `name` changed as [`changed`].
#[track_caller]
fn refused<T: Object>(name: &str, from: &str, to: &str) -> Refusal {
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
fn an_external_name_that_is_an_address_is_kept_as_a_name() {
    // What the records of such a Service are is step 06's (D221): here it is only a name.
    let services: Vec<Service> = items("services");
    let ServiceKind::External(external) = service(&services, "labelled/external-name-address")
        .kind()
        .clone()
    else {
        panic!("an ExternalName service");
    };
    assert_eq!(external.to_string(), "192.0.2.1.");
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

#[test]
fn rfc1123_s2_1_a_hostname_or_an_external_name_not_of_labels_is_refused() {
    let refusal = refused::<EndpointSlice>(
        "endpointslices",
        "\"hostname\":\"manual-a\"",
        "\"hostname\":\"Manual-A\"",
    );
    assert_eq!(refusal.reason(), Invalid::Hostname);
    let from = "\"externalName\":\"example.com\"";
    for name in ["exa_mple.com", "example..com", ""] {
        let to = format!("\"externalName\":\"{name}\"");
        let refusal = refused::<Service>("services", from, &to);
        assert_eq!(refusal.reason(), Invalid::ExternalName, "{name:?}");
    }
    let dotted = changed::<Service>("services", from, "\"externalName\":\"example.com.\"");
    assert_eq!(dotted.refused(), [], "a trailing dot is allowed");
}

// --- the checks of `discovery/v1` and `core/v1` ---

#[test]
fn an_ipv6_address_in_an_ipv4_slice_refuses_the_slice_whole() {
    let list = changed::<EndpointSlice>("endpointslices", "\"192.0.2.10\"", "\"2001:db8::10\"");
    let [refusal] = list.refused() else {
        panic!("one refused");
    };
    assert_eq!(
        (
            refusal.namespace(),
            refusal.name(),
            refusal.version().map(ResourceVersion::as_str)
        ),
        (Some("labelled"), Some("manual-ipv4"), Some("542"))
    );
    assert_eq!(refusal.reason(), Invalid::Address);
    assert_eq!(
        refusal.to_string(),
        "labelled/manual-ipv4: address not of the slice's type"
    );
    assert!(
        list.items().iter().all(|s| s.name() != "manual-ipv4"),
        "not half-kept"
    );
    let from = "\"addressType\":\"IPv4\",\"endpoints\":[{\"addresses\":[\"192.0.2.10\"]";
    let to = "\"addressType\":\"IPv5\",\"endpoints\":[{\"addresses\":[\"192.0.2.10\"]";
    let refusal = refused::<EndpointSlice>("endpointslices", from, to);
    assert_eq!(refusal.reason(), Invalid::AddressType);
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
    let to = "\"clusterIPs\":[\"10.96.70.103\"],\"type\":\"Tunnel\"";
    assert_eq!(
        refused::<Service>("services", from, to).reason(),
        Invalid::ServiceType
    );
}

#[test]
fn an_object_not_of_its_json_fails_the_list() {
    let changed = replace(&body("services"), "\"port\":5432", "\"port\":\"5432\"");
    assert!(matches!(
        List::<Service>::parse(&changed),
        Err(ListError::Json(_))
    ));
}
