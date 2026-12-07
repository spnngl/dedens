//! Captures, and captures changed in one place, read by k8s-openapi as kube-rs reads them and mapped.

use dedens_kubernetes::{EndpointSlice, Namespace, Refusal, Service};
use dedens_testkit::kubernetes::Request;
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use serde::de::DeserializeOwned;

/// The newest minor captured, whose objects the tests name.
pub(crate) const MINOR: &str = "1.37";

/// The body of the capture `name` of `minor`.
#[track_caller]
pub(crate) fn body_of(minor: &str, name: &str) -> Vec<u8> {
    Request::read(minor, name).body
}

/// The body of the capture `name` of [`MINOR`].
#[track_caller]
pub(crate) fn body(name: &str) -> Vec<u8> {
    body_of(MINOR, name)
}

/// `bytes` with `from`, found exactly once, replaced by `to`.
#[track_caller]
pub(crate) fn replace(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).expect("a UTF-8 capture");
    assert_eq!(text.matches(from).count(), 1, "`{from}` once");
    text.replacen(from, to, 1).into_bytes()
}

/// An object of this crate and the k8s-openapi type it is mapped from.
pub(crate) trait Mapped: for<'a> TryFrom<&'a Self::Api, Error = Refusal> + Clone {
    /// The k8s-openapi type.
    type Api: k8s_openapi::ListableResource + DeserializeOwned;
}

impl Mapped for Service {
    type Api = core::Service;
}

impl Mapped for EndpointSlice {
    type Api = discovery::EndpointSlice;
}

impl Mapped for Namespace {
    type Api = core::Namespace;
}

/// The items of a list body, mapped: those kept, and those refused.
pub(crate) struct List<T> {
    items: Vec<T>,
    refused: Vec<Refusal>,
}

impl<T: Mapped> List<T> {
    /// The list `body` read by k8s-openapi, its items mapped.
    pub(crate) fn parse(body: &[u8]) -> serde_json::Result<Self> {
        let list: k8s_openapi::List<T::Api> = serde_json::from_slice(body)?;
        let (mut items, mut refused) = (Vec::new(), Vec::new());
        for item in &list.items {
            match T::try_from(item) {
                Ok(object) => items.push(object),
                Err(refusal) => refused.push(refusal),
            }
        }
        Ok(Self { items, refused })
    }

    /// The items kept.
    pub(crate) fn items(&self) -> &[T] {
        &self.items
    }

    /// The items refused.
    pub(crate) fn refused(&self) -> &[Refusal] {
        &self.refused
    }
}
