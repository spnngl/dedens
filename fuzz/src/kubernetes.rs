//! Target of dedens-kubernetes: an object of the API server as k8s-openapi reads it, mapped (D223).

use dedens_kubernetes::{EndpointSlice, Endpoints, Namespace, Refusal, Service};
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use k8s_openapi::{List, ListableResource};
use serde::de::DeserializeOwned;

/// Arbitrary bytes read by k8s-openapi, as kube-rs reads them, as a Service, an `EndpointSlice` and a Namespace, and
/// as a list of each (the captures are lists), each object then mapped. A Service keeps every port or is refused; a
/// slice keeps or counts each of its endpoints and ports; a refusal is shown on one line.
///
/// # Panics
///
/// On a panic of `dedens-kubernetes`, on an endpoint or a port neither kept nor counted, or on a refusal shown on more
/// than one line.
pub fn kubernetes_object(data: &[u8]) {
    each::<core::Service>(data, |service| {
        if let Ok(mapped) = Service::try_from(service).map_err(|refusal| shown(&refusal)) {
            let ports = service.spec.as_ref().and_then(|s| s.ports.as_ref());
            assert_eq!(
                mapped.ports().len(),
                ports.map_or(0, Vec::len),
                "every port"
            );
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
                slice.endpoints.len() + ports,
                "each endpoint and port kept or counted"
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

/// A refusal shown, which stays on one line.
fn shown(refusal: &Refusal) {
    assert!(!refusal.to_string().contains('\n'), "{refusal:?}");
}
