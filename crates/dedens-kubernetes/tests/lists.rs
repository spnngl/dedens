//! Lists (`ListMeta`: `resourceVersion`, `continue`) and every capture of every minor read by its request: a list, a
//! watch stream, or a `Status` for a response other than 200.

use dedens_kubernetes::{
    EndpointSlice, Event, Failure, Lines, List, ListError, Namespace, Object, Service, Status,
};
use dedens_testkit::kubernetes::{MINORS, Request};

use crate::util::{MINOR, body, replace};

/// Reads `request` as its path says; `false` for one that is no list, watch or `Status` (API discovery).
#[track_caller]
fn read(request: &Request) -> bool {
    let (path, query) = request
        .request
        .trim_start_matches("GET ")
        .split_once('?')
        .unwrap_or((request.request.trim_start_matches("GET "), ""));
    if request.status != 200 {
        let status = Status::parse(&request.body).expect("a status");
        assert_eq!(status.code(), request.status, "{}", request.name);
        return true;
    }
    let watch = query.split('&').any(|p| p == "watch=true");
    match path.rsplit('/').next() {
        Some("services") => check::<Service>(request, watch),
        Some("endpointslices") => check::<EndpointSlice>(request, watch),
        Some("namespaces") => check::<Namespace>(request, watch),
        _ => return false,
    }
    true
}

/// Every object of a list or a watch stream typed, none refused.
#[track_caller]
fn check<T: Object + std::fmt::Debug>(request: &Request, watch: bool) {
    let name = &request.name;
    if !watch {
        let list = List::<T>::parse(&request.body).expect("a list");
        assert_eq!(list.refused(), [], "{name}");
        return;
    }
    let mut stream = Lines::new();
    stream.push(&request.body);
    while let Some(line) = stream.line().expect("a line") {
        let event = Event::<T>::parse(line);
        assert!(
            matches!(
                event,
                Ok(Event::Added(_)
                    | Event::Modified(_)
                    | Event::Deleted(_)
                    | Event::Bookmark(_)
                    | Event::Error(_))
            ),
            "{name}: {event:?}"
        );
    }
    stream.finish().expect("whole lines");
}

#[test]
fn every_capture_of_every_minor_reads() {
    for minor in MINORS {
        let requests = Request::all(minor);
        let read = requests.iter().filter(|request| read(request)).count();
        // All but API discovery.
        assert_eq!(read, requests.len() - 1, "{minor}");
    }
}

#[test]
fn pages_follow_their_continue_tokens_to_the_whole_list() {
    let whole: Vec<String> = List::<Service>::parse(&body("services"))
        .expect("a list")
        .items()
        .iter()
        .map(|s| format!("{}/{}", s.namespace(), s.name()))
        .collect();
    let mut paged = Vec::new();
    let mut page = 1;
    loop {
        let request = Request::read(MINOR, &format!("services-page-{page}"));
        let list = List::<Service>::parse(&request.body).expect("a page");
        assert_eq!(list.version().as_str(), "728");
        paged.extend(
            list.items()
                .iter()
                .map(|s| format!("{}/{}", s.namespace(), s.name())),
        );
        let Some(next) = list.next() else { break };
        page += 1;
        let following = Request::read(MINOR, &format!("services-page-{page}"));
        assert!(
            following
                .request
                .ends_with(&format!("continue={}", next.as_str()))
        );
    }
    assert_eq!(paged, whole);
}

#[test]
fn a_list_without_a_resource_version_is_an_error() {
    let changed = replace(
        &body("namespaces"),
        "\"metadata\":{\"resourceVersion\":\"728\"}",
        "\"metadata\":{}",
    );
    assert!(matches!(
        List::<Namespace>::parse(&changed),
        Err(ListError::Version)
    ));
}

#[test]
fn an_expired_continue_token_is_a_status_of_410() {
    let status = Status::parse(&body("endpointslices-continue-expired")).expect("a status");
    assert_eq!(
        (status.failure(), status.reason()),
        (Failure::Expired, Some("Expired"))
    );
}

#[test]
fn refused_credentials_and_permissions_are_statuses() {
    for (name, failure) in [
        ("services-unauthorized", Failure::Unauthorized),
        ("services-forbidden", Failure::Forbidden),
        ("endpointslices-watch-forbidden", Failure::Forbidden),
    ] {
        let status = Status::parse(&body(name)).expect("a status");
        assert_eq!(status.failure(), failure, "{name}");
        assert!(!status.message().is_empty(), "{name}");
    }
    let changed = replace(
        &body("services-forbidden"),
        "\"code\":403",
        "\"code\":70000",
    );
    assert!(
        Status::parse(&changed).is_err(),
        "a code outside 0 to 65535"
    );
}
