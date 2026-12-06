//! A page of a list (`ServiceList`, `EndpointSliceList`, `NamespaceList`): its items and its `ListMeta`
//! (`apimachinery` `pkg/apis/meta/v1/types.go`), the `resourceVersion` a watch starts from and the `continue` token
//! of the next page, absent on the last. Its size is bounded by the caller, which asked for it (step 07).

use serde::Deserialize;
use serde_json::value::RawValue;

use crate::object::{Object, ObjectError, Refusal, ResourceVersion};

/// A page of a list of objects `T`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List<T> {
    items: Vec<T>,
    refused: Vec<Refusal>,
    version: ResourceVersion,
    next: Option<Continue>,
}

/// The `continue` token of the next page of a list: opaque, never empty.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Continue(Box<str>);

impl Continue {
    /// The token as the API server wrote it, for the `continue` parameter of the next request.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A body that is not a list of the API's.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ListError {
    /// Not a list's JSON, or an item not of its kind's JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A list without a resource version.
    #[error("list without a resource version")]
    Version,
}

impl<T: Object> List<T> {
    /// Reads a page of a list.
    ///
    /// # Errors
    ///
    /// [`ListError`] when `body` is not a list of `T` with a resource version; an item failing a check is refused,
    /// not an error.
    pub fn parse(body: &[u8]) -> Result<Self, ListError> {
        let wire: WireList<'_> = serde_json::from_slice(body)?;
        let mut items = Vec::new();
        let mut refused = Vec::new();
        for item in wire.items.into_iter().flatten() {
            match T::read(item.get().as_bytes()) {
                Ok(item) => items.push(item),
                Err(ObjectError::Refused(refusal)) => refused.push(refusal),
                Err(ObjectError::Json(error)) => return Err(ListError::Json(error)),
            }
        }
        Ok(Self {
            items,
            refused,
            version: wire
                .metadata
                .resource_version
                .as_deref()
                .and_then(ResourceVersion::new)
                .ok_or(ListError::Version)?,
            next: wire
                .metadata
                .next
                .filter(|token| !token.is_empty())
                .map(|token| Continue(token.into())),
        })
    }
}

impl<T> List<T> {
    /// The objects of the page that passed every check.
    #[must_use]
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// The objects of the page that failed one.
    #[must_use]
    pub fn refused(&self) -> &[Refusal] {
        &self.refused
    }

    /// The version of the list, where a watch of what follows starts.
    #[must_use]
    pub fn version(&self) -> &ResourceVersion {
        &self.version
    }

    /// The token of the next page; `None` on the last.
    #[must_use]
    pub fn next(&self) -> Option<&Continue> {
        self.next.as_ref()
    }
}

#[derive(Deserialize)]
struct WireList<'a> {
    metadata: WireListMeta,
    #[serde(borrow)]
    items: Option<Vec<&'a RawValue>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireListMeta {
    resource_version: Option<String>,
    #[serde(rename = "continue")]
    next: Option<String>,
}
