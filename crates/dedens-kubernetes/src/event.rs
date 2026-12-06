//! A watch stream (`?watch=true`): newline-delimited JSON, one `WatchEvent` to a line (`apimachinery`
//! `pkg/apis/meta/v1/watch.go`; its types `pkg/watch/watch.go`): `ADDED`, `MODIFIED` and `DELETED` with the object,
//! `BOOKMARK` with only its `resourceVersion`, `ERROR` with a `Status` (`pkg/apis/meta/v1/types.go`). A watch from a
//! resource version too old is answered HTTP 200 and one `ERROR` of code 410; an expired `continue` token of a list,
//! HTTP 410 with the same `Status` (`testdata/kubernetes/README.md`).
//!
//! [`Lines`] cuts the stream into lines of at most [`MAX_EVENT_BYTES`]; [`Event::parse`] reads one. Any error of
//! either ends the stream: the caller lists again.

use serde::Deserialize;
use serde_json::value::RawValue;

use crate::object::{Object, ObjectError, Refusal, ResourceVersion};

/// The longest line of a watch stream, its newline not counted: the largest request the API server takes,
/// `MaxRequestBodyBytes` (`staging/src/k8s.io/apiserver/pkg/server/config.go`), so the largest object it can hold
/// (etcd's default request limit, 1.5 MiB, is lower). client-go reads a frame of any length.
pub const MAX_EVENT_BYTES: usize = 3 * 1024 * 1024;

/// Cuts a watch stream into its lines. Called for its lines after each push, it holds at most [`MAX_EVENT_BYTES`]
/// and the bytes of that push.
#[derive(Debug, Default)]
pub struct Lines {
    buf: Vec<u8>,
    /// Where the next line starts in `buf`.
    start: usize,
    /// Where the search for its newline goes on: no newline before.
    scanned: usize,
}

/// A watch stream that cannot be cut into lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// A line longer than [`MAX_EVENT_BYTES`].
    #[error("watch event longer than {MAX_EVENT_BYTES} bytes")]
    TooLong,
    /// The stream ended inside a line.
    #[error("watch stream ended {0} bytes into a line")]
    Truncated(usize),
}

impl Lines {
    /// No bytes yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends bytes read from the stream, after the lines taken so far are dropped.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.drain(..self.start);
        self.scanned -= self.start;
        self.start = 0;
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole line, without its newline; `None` until more bytes are pushed.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`] when the line is longer than [`MAX_EVENT_BYTES`], whether its newline came or not; the
    /// stream is over, and the error repeats.
    pub fn line(&mut self) -> Result<Option<&[u8]>, FrameError> {
        let unscanned = self.buf.get(self.scanned..).unwrap_or_default();
        let Some(newline) = unscanned.iter().position(|&b| b == b'\n') else {
            self.scanned = self.buf.len();
            return if self.scanned - self.start > MAX_EVENT_BYTES {
                Err(FrameError::TooLong)
            } else {
                Ok(None)
            };
        };
        let end = self.scanned + newline;
        if end - self.start > MAX_EVENT_BYTES {
            self.scanned = end;
            return Err(FrameError::TooLong);
        }
        let start = self.start;
        self.start = end + 1;
        self.scanned = self.start;
        Ok(self.buf.get(start..end))
    }

    /// Checks the stream ended between two lines.
    ///
    /// # Errors
    ///
    /// [`FrameError::Truncated`] when bytes of a line are left.
    pub fn finish(&self) -> Result<(), FrameError> {
        match self.buf.len() - self.start {
            0 => Ok(()),
            left => Err(FrameError::Truncated(left)),
        }
    }
}

/// An event of a watch of objects `T`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<T> {
    /// `ADDED`: a new object.
    Added(T),
    /// `MODIFIED`: the new version of an object.
    Modified(T),
    /// `DELETED`: the last version of an object.
    Deleted(T),
    /// `ADDED`, `MODIFIED` or `DELETED` of an object refused: the version held, if any, goes too.
    Refused(Refusal),
    /// `BOOKMARK`: the stream is at this version.
    Bookmark(ResourceVersion),
    /// `ERROR`: the watch failed and is over.
    Error(Status),
}

/// A line of a watch stream that is not an event.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EventError {
    /// Not a `WatchEvent`, or its object not of its type's JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A `type` other than the five of the API.
    #[error("unknown watch event type {0:?}")]
    Type(Box<str>),
    /// A `BOOKMARK` without a resource version.
    #[error("bookmark without a resource version")]
    Bookmark,
    /// An `ERROR` whose object is no `Status`.
    #[error("error event: {0}")]
    Status(#[from] StatusError),
}

impl<T: Object> Event<T> {
    /// Reads one line of a watch stream.
    ///
    /// # Errors
    ///
    /// [`EventError`] when `line` is not an event of the API's.
    pub fn parse(line: &[u8]) -> Result<Self, EventError> {
        let wire: WireEvent<'_> = serde_json::from_slice(line)?;
        let object = wire.object.get().as_bytes();
        let change = |event: fn(T) -> Self| match T::read(object) {
            Ok(object) => Ok(event(object)),
            Err(ObjectError::Refused(refusal)) => Ok(Self::Refused(refusal)),
            Err(ObjectError::Json(error)) => Err(EventError::Json(error)),
        };
        match wire.kind.as_str() {
            "ADDED" => change(Self::Added),
            "MODIFIED" => change(Self::Modified),
            "DELETED" => change(Self::Deleted),
            "BOOKMARK" => {
                let bookmark: WireBookmark = serde_json::from_slice(object)?;
                bookmark
                    .metadata
                    .resource_version
                    .as_deref()
                    .and_then(ResourceVersion::new)
                    .map(Self::Bookmark)
                    .ok_or(EventError::Bookmark)
            }
            "ERROR" => Ok(Self::Error(Status::parse(object)?)),
            other => Err(EventError::Type(other.into())),
        }
    }
}

/// Why a request failed or a watch ended: a `Status` of `Failure` (`pkg/apis/meta/v1/types.go`), the body of a
/// response other than 200 or the object of an `ERROR` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    code: u16,
    reason: Option<Box<str>>,
    message: Box<str>,
}

/// What a [`Status`] says to do, by its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// 410, reason `Expired` or `Gone`: the resource version or `continue` token is too old; list again (client-go
    /// `isExpiredError`, `tools/cache/reflector.go`).
    Expired,
    /// 401: the credentials are refused.
    Unauthorized,
    /// 403: the service account may not read the resource.
    Forbidden,
    /// Any other code.
    Other,
}

/// A body that is not a `Status`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusError {
    /// Not a `Status`'s JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A `code` absent or outside 0 to 65535.
    #[error("status without a code")]
    Code,
}

impl Status {
    /// Reads a `Status`.
    ///
    /// # Errors
    ///
    /// [`StatusError`] when `json` is not a `Status` with a code.
    pub fn parse(json: &[u8]) -> Result<Self, StatusError> {
        let wire: WireStatus = serde_json::from_slice(json)?;
        let code = wire
            .code
            .and_then(|code| u16::try_from(code).ok())
            .ok_or(StatusError::Code)?;
        Ok(Self {
            code,
            reason: wire.reason.map(Into::into),
            message: wire.message.unwrap_or_default().into(),
        })
    }

    /// What the status says to do.
    #[must_use]
    pub fn failure(&self) -> Failure {
        match self.code {
            410 => Failure::Expired,
            401 => Failure::Unauthorized,
            403 => Failure::Forbidden,
            _ => Failure::Other,
        }
    }

    /// The code, an HTTP status.
    #[must_use]
    pub fn code(&self) -> u16 {
        self.code
    }

    /// The reason, a word (`Expired`, `Forbidden`).
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The message, for a person.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

#[derive(Deserialize)]
struct WireEvent<'a> {
    #[serde(rename = "type")]
    kind: String,
    #[serde(borrow)]
    object: &'a RawValue,
}

#[derive(Deserialize)]
struct WireBookmark {
    metadata: WireVersion,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireVersion {
    resource_version: Option<String>,
}

#[derive(Deserialize)]
struct WireStatus {
    code: Option<i64>,
    reason: Option<String>,
    message: Option<String>,
}
