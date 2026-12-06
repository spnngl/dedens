//! The Kubernetes API objects a cluster domain is built from (D221), read from the API server's JSON (D223): Services,
//! `EndpointSlices` and Namespaces with the fields their records need, lists of them, the events of a watch and the
//! `Status` of a failure. No I/O here: the caller reads the bytes and hands them over.
//!
//! An object is checked whole at the boundary and refused whole when a field fails, never half kept: the [`Refusal`]
//! names it and says why, for the caller to count and to drop the version it held. A watch stream is cut into lines
//! by [`Lines`], each at most [`MAX_EVENT_BYTES`], and each read by [`Event::parse`]; a list by [`List::parse`].

mod event;
mod list;
mod object;

pub use event::{
    Event, EventError, Failure, FrameError, Lines, MAX_EVENT_BYTES, Status, StatusError,
};
pub use list::{Continue, List, ListError};
pub use object::{
    Endpoint, EndpointPort, EndpointSlice, Endpoints, Invalid, Label, LabelError, Namespace,
    Object, ObjectError, Protocol, Refusal, ResourceVersion, Service, ServiceKind, ServicePort,
};
