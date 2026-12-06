//! The integration tests of `dedens-kubernetes`, one binary (D162): a module per topic, with the RFC and section in
//! its docs and in the names of its tests. The data is the API server's captured responses (D220); a hostile input is
//! a capture changed, the change written beside.

mod events;
mod lists;
mod objects;
mod util;
