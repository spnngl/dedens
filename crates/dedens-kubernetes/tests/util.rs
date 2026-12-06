//! Captures, and captures changed in one place.

use dedens_testkit::kubernetes::Request;

/// The newest minor captured, whose objects the tests name.
pub(crate) const MINOR: &str = "1.37";

/// The body of the capture `name` of [`MINOR`].
#[track_caller]
pub(crate) fn body(name: &str) -> Vec<u8> {
    Request::read(MINOR, name).body
}

/// `bytes` with `from`, found exactly once, replaced by `to`.
#[track_caller]
pub(crate) fn replace(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).expect("a UTF-8 capture");
    assert_eq!(text.matches(from).count(), 1, "`{from}` once");
    text.replacen(from, to, 1).into_bytes()
}

/// The lines of a watch capture, without their newlines.
pub(crate) fn lines(body: &[u8]) -> Vec<&[u8]> {
    body.split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .collect()
}
