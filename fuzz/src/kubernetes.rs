//! Target of dedens-kubernetes: an object of the API server as k8s-openapi reads it, mapped (D223).

use dedens_kubernetes::{EndpointSlice, Endpoints, Invalid, Items, Namespace, Refusal, Service};
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use k8s_openapi::{List, ListableResource};
use serde::de::DeserializeOwned;

/// What a refusal shows of the namespace and of the name, each: `MAX_SHOWN` of the crate, then the cut's mark.
const SHOWN: usize = 253 + '…'.len_utf8();

/// Arbitrary bytes read by k8s-openapi, as kube-rs reads them, as a Service, an `EndpointSlice` and a Namespace, and
/// as a list of each (the captures are lists), each object then mapped. A Service keeps every port as written or is
/// refused; a slice keeps or counts each of its endpoints and ports, and counts only what is dropped per element; a
/// refusal is shown on one line without a control character, within a bound.
///
/// # Panics
///
/// On a panic of `dedens-kubernetes`, on an endpoint or a port neither kept nor counted, on a port number changed, on
/// a refusal's reason counted for a slice kept, or on a refusal shown on more than one line or past its bound.
pub fn kubernetes_object(data: &[u8]) {
    each::<core::Service>(data, |service| {
        if let Ok(mapped) = Service::try_from(service).map_err(|refusal| shown(&refusal)) {
            let ports = service
                .spec
                .as_ref()
                .and_then(|s| s.ports.as_deref())
                .unwrap_or_default();
            let wire: Vec<Option<u16>> = ports.iter().map(|p| u16::try_from(p.port).ok()).collect();
            let kept: Vec<Option<u16>> = mapped
                .ports()
                .iter()
                .map(|p| Some(p.number().get()))
                .collect();
            assert_eq!(kept, wire, "every port, as written");
        }
    });
    each::<discovery::EndpointSlice>(data, |slice| {
        if let Ok(mapped) = EndpointSlice::try_from(slice).map_err(|refusal| shown(&refusal)) {
            let endpoints = match mapped.endpoints() {
                Endpoints::Ipv4(endpoints) => endpoints.len(),
                Endpoints::Ipv6(endpoints) => endpoints.len(),
                Endpoints::Fqdn(endpoints) => endpoints.len(),
            };
            let ports = slice.ports.as_ref().map_or(0, Vec::len);
            assert_eq!(
                endpoints + mapped.ports().len() + mapped.dropped().len(),
                slice.endpoints.items().len() + ports,
                "each endpoint and port kept or counted"
            );
            assert!(
                mapped.dropped().iter().all(|why| matches!(
                    why,
                    Invalid::Address
                        | Invalid::Hostname
                        | Invalid::Port
                        | Invalid::PortName
                        | Invalid::Protocol
                )),
                "{:?}: a refusal's reason counted for a slice kept",
                mapped.dropped()
            );
        }
    });
    each::<core::Namespace>(data, |namespace| {
        drop(Namespace::try_from(namespace).map_err(|refusal| shown(&refusal)));
    });
}

/// `data` as one object `T` and as a list of them, `map` called on each object read.
fn each<T: ListableResource + DeserializeOwned>(data: &[u8], map: impl Fn(&T)) {
    if let Ok(object) = serde_json::from_slice::<T>(data) {
        map(&object);
    }
    if let Ok(list) = serde_json::from_slice::<List<T>>(data) {
        list.items.iter().for_each(map);
    }
}

/// A refusal shown, which stays on one line, holds no control character, and is no longer than its namespace, its name
/// and its reason cut at the crate's bound make: `<namespace>/<name>: <reason>`.
fn shown(refusal: &Refusal) {
    let text = refusal.to_string();
    assert!(!text.chars().any(char::is_control), "{refusal:?}");
    let bound = 2 * SHOWN + "/: ".len() + refusal.reason().to_string().len();
    assert!(text.len() <= bound, "{} bytes: {refusal:?}", text.len());
}
