//! Watch streams (`WatchEvent`, newline-delimited JSON): lines of at most `MAX_EVENT_BYTES`, the five event types, an
//! expired resource version answered by an `ERROR` event of code 410 in a stream of HTTP 200.

use dedens_kubernetes::{
    EndpointSlice, Event, EventError, Failure, FrameError, Invalid, Lines, MAX_EVENT_BYTES,
    Namespace, Service,
};

use crate::util::{body, lines, replace};

/// The events of the watch capture `name`, its bytes pushed `chunk` at a time.
#[track_caller]
fn events<T: dedens_kubernetes::Object>(name: &str, chunk: usize) -> Vec<Event<T>> {
    let body = body(name);
    let mut stream = Lines::new();
    let mut events = Vec::new();
    for bytes in body.chunks(chunk) {
        stream.push(bytes);
        while let Some(line) = stream.line().expect("a line") {
            events.push(Event::parse(line).expect("an event"));
        }
    }
    stream.finish().expect("whole lines");
    events
}

/// The last line of the services watch capture: a `BOOKMARK`.
fn bookmark() -> Vec<u8> {
    let body = body("services-watch");
    lines(&body).last().expect("a line").to_vec()
}

#[test]
fn a_watch_holds_each_change_and_ends_with_a_bookmark() {
    let events: Vec<Event<Service>> = events("services-watch", usize::MAX);
    let count = |kind: fn(&Event<Service>) -> bool| events.iter().filter(|e| kind(e)).count();
    assert_eq!(count(|e| matches!(e, Event::Added(_))), 1);
    assert_eq!(count(|e| matches!(e, Event::Modified(_))), 2);
    assert_eq!(count(|e| matches!(e, Event::Deleted(_))), 1);
    let Some(Event::Bookmark(version)) = events.last() else {
        panic!("a bookmark last");
    };
    assert_eq!(version.as_str(), "1010");
}

#[test]
fn bytes_pushed_one_at_a_time_cut_the_same_lines() {
    let whole: Vec<Event<EndpointSlice>> = events("churn-endpointslices-watch", usize::MAX);
    assert_eq!(
        events::<EndpointSlice>("churn-endpointslices-watch", 1),
        whole
    );
    assert_eq!(
        events::<EndpointSlice>("churn-endpointslices-watch", 4093),
        whole
    );
    assert_eq!(
        events::<Namespace>("namespaces-watch", 1).len(),
        events::<Namespace>("namespaces-watch", 64).len()
    );
}

#[test]
fn an_expired_resource_version_ends_the_watch_with_an_error_of_410() {
    let events: Vec<Event<EndpointSlice>> = events("endpointslices-watch-expired", usize::MAX);
    let [Event::Error(status)] = events.as_slice() else {
        panic!("one error event: {events:?}");
    };
    assert_eq!((status.code(), status.failure()), (410, Failure::Expired));
    assert_eq!(status.reason(), Some("Expired"));
    assert_eq!(status.message(), "too old resource version: 1 (765)");
}

#[test]
fn the_line_bound_is_the_api_servers_largest_request() {
    assert_eq!(
        MAX_EVENT_BYTES,
        3 * 1024 * 1024,
        "`MaxRequestBodyBytes` (D223)"
    );
}

#[test]
fn a_line_of_max_event_bytes_is_cut_and_one_more_ends_the_stream() {
    let bookmark = bookmark();
    let mut line = bookmark.clone();
    // Spaces after the JSON, up to the bound.
    line.resize(MAX_EVENT_BYTES, b' ');
    // After a line of the same push: the bound is the line's, not the buffer's.
    let mut stream = Lines::new();
    stream.push(&[bookmark.as_slice(), b"\n", &line].concat());
    assert!(stream.line().expect("the bookmark").is_some());
    assert_eq!(stream.line(), Ok(None), "no newline yet");
    stream.push(b"\n");
    let cut = stream
        .line()
        .expect("a line")
        .expect("a whole line")
        .to_vec();
    assert!(matches!(
        Event::<Service>::parse(&cut),
        Ok(Event::Bookmark(_))
    ));
    stream.finish().expect("whole lines");
    let mut stream = Lines::new();
    stream.push(&[bookmark.as_slice(), b"\n", &line, b"\n"].concat());
    assert!(stream.line().expect("the bookmark").is_some());
    assert!(stream.line().expect("a line of the bound").is_some());

    line.push(b' ');
    let mut stream = Lines::new();
    stream.push(&line);
    assert_eq!(
        stream.line(),
        Err(FrameError::TooLong),
        "before its newline"
    );
    assert_eq!(stream.line(), Err(FrameError::TooLong), "the error repeats");
    let mut stream = Lines::new();
    stream.push(&bookmark);
    stream.push(b"\n");
    line.push(b'\n');
    stream.push(&line);
    assert!(stream.line().expect("the bookmark").is_some());
    assert_eq!(stream.line(), Err(FrameError::TooLong), "with its newline");
}

#[test]
fn a_stream_cut_inside_a_line_is_truncated() {
    let body = body("services-watch");
    let cut = body.get(..body.len() - 10).expect("a long capture");
    let mut stream = Lines::new();
    stream.push(cut);
    // Bounded: a framer yielding lines forever must fail here, not take the machine's memory.
    let whole = (0..=body.len())
        .take_while(|_| stream.line().expect("a line").is_some())
        .count();
    let rest = cut.len() - cut.iter().rposition(|&b| b == b'\n').expect("a newline") - 1;
    assert_eq!(stream.finish(), Err(FrameError::Truncated(rest)));
    assert_eq!(whole, lines(&body).len() - 1, "the lines before the cut");
    let partial = cut.get(cut.len() - rest..).expect("the rest");
    assert!(matches!(
        Event::<Service>::parse(partial),
        Err(EventError::Json(_))
    ));
}

#[test]
fn an_unknown_event_type_or_a_bookmark_without_a_version_is_an_error() {
    let bookmark = bookmark();
    let unknown = replace(&bookmark, "\"type\":\"BOOKMARK\"", "\"type\":\"SYNC\"");
    assert!(matches!(Event::<Service>::parse(&unknown), Err(EventError::Type(t)) if &*t == "SYNC"));
    let versionless = replace(
        &bookmark,
        "\"resourceVersion\":\"1010\"",
        "\"resourceVersion\":\"\"",
    );
    assert!(matches!(
        Event::<Service>::parse(&versionless),
        Err(EventError::Bookmark)
    ));
    let error = replace(
        &body("endpointslices-watch-expired"),
        "\"code\":410",
        "\"code\":-1",
    );
    let line = lines(&error).first().copied().expect("a line");
    assert!(matches!(
        Event::<Service>::parse(line),
        Err(EventError::Status(_))
    ));
}

#[test]
fn an_event_of_an_object_failing_a_check_carries_its_key_and_version() {
    let body = body("services-watch");
    let added = lines(&body).first().copied().expect("a line");
    let changed = replace(
        added,
        "\"metadata\":{\"name\":\"",
        "\"metadata\":{\"name\":\"X",
    );
    let Ok(Event::<Service>::Refused(refusal)) = Event::parse(&changed) else {
        panic!("a refused object");
    };
    assert_eq!(refusal.reason(), Invalid::Name);
    assert!(refusal.name().is_some_and(|name| name.starts_with('X')));
    assert!(refusal.version().is_some());
}
