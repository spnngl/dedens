//! The Kubernetes API objects a cluster domain is built from (D221), mapped from k8s-openapi's types (D223): Services,
//! `EndpointSlices` and Namespaces with the fields their records need. No I/O here: kube-rs reads the API server
//! (step 07) and hands its objects over, each mapped by `TryFrom`.
//!
//! An object is checked at the boundary: refused whole when a field that makes it meaningless fails, the [`Refusal`]
//! naming it and saying why, for the caller to count and to drop the version it held; an endpoint or a port of a slice
//! that fails alone is dropped, counted in [`EndpointSlice::dropped`].

mod object;

pub use object::{
    Endpoint, EndpointPort, EndpointSlice, Endpoints, Invalid, Items, Label, LabelError, Namespace,
    Protocol, Refusal, Service, ServiceKind, ServicePort,
};
