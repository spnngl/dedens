//! The cluster domain (D221) from the Kubernetes API: the objects its records are built from, mapped from
//! k8s-openapi's types (D223), the [`Mirror`] that holds them and the [`Version`] built from it (D225). No I/O here:
//! kube-rs reads the API server (step 07) and hands its objects over, each mapped by `TryFrom`, as [`Event`]s and
//! [`List`]s; the server (step 08) builds a version when the mirror changed and swaps it in.
//!
//! An object is checked at the boundary: refused whole when a field that makes it meaningless fails, the [`Refusal`]
//! naming it and saying why, for the caller to count and to drop the version it held; an endpoint or a port of a slice
//! that fails alone is dropped, counted in [`EndpointSlice::dropped`].

mod build;
mod mirror;
mod next;
mod object;
mod settings;

pub use build::{BuildError, LeftOut, Version, next_serial};
pub use mirror::{Change, Counts, Event, Hits, List, Mirror, Resources};
pub use next::{Changes, Next};
pub use object::{
    Endpoint, EndpointPort, EndpointSlice, Endpoints, Invalid, Items, Label, LabelError, Namespace,
    Protocol, Refusal, Service, ServiceKind, ServicePort,
};
pub use settings::{
    Bounds, Debounce, Namespaces, Selector, SelectorError, ServiceKey, Settings, SettingsError,
    ZoneTtl,
};
