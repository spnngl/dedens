//! The captures of `testdata/kubernetes/` (D220): each is JSON beside the request that got it, the pages make the
//! list, the watches show every kind of event, the errors are the Statuses the server sent, no credential is kept, and
//! each answer of `CoreDNS` shows what the object it asks about is.

use std::collections::BTreeSet;
use std::fs;

use dedens_proto::Rcode;
use dedens_testkit::kubernetes::golden::{Answer, Part, Run, compare};
use dedens_testkit::kubernetes::{self, MINORS, Request};
use dedens_testkit::path;
use serde_json::Value;

/// The `metadata.name` of each item of a list.
fn item_names(list: &Value) -> BTreeSet<String> {
    list["items"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|item| {
            item["metadata"]["name"]
                .as_str()
                .expect("a name")
                .to_owned()
        })
        .collect()
}

/// The event types of a watch, in order.
fn types(watch: &Request) -> Vec<String> {
    watch
        .values()
        .iter()
        .map(|event| event["type"].as_str().expect("a type").to_owned())
        .collect()
}

/// The resource version of a list or of an event's object.
fn version(value: &Value) -> u64 {
    value["metadata"]["resourceVersion"]
        .as_str()
        .expect("a version")
        .parse()
        .expect("a number")
}

#[test]
fn each_capture_is_json_beside_its_request() {
    for minor in MINORS {
        let requests = Request::all(minor);
        let files = fs::read_dir(path(&format!("kubernetes/{minor}/api")))
            .expect("a directory")
            .count();
        assert_eq!(
            files,
            2 * requests.len(),
            "{minor}: a .json and a .txt each"
        );
        for request in requests {
            assert!(!request.values().is_empty(), "{minor} {}", request.name);
            assert_eq!(
                request.content_type, "application/json",
                "{minor} {}",
                request.name
            );
            assert!(
                request.request.starts_with("GET /api"),
                "{minor} {}",
                request.name
            );
            assert!(
                [200, 401, 403, 410].contains(&request.status),
                "{minor} {}",
                request.name
            );
        }
    }
}

#[test]
fn the_pages_make_the_list() {
    for minor in MINORS {
        for kind in ["namespaces", "services", "endpointslices"] {
            let list = Request::read(minor, kind).values().remove(0);
            let mut names = BTreeSet::new();
            for number in 1.. {
                let page = Request::read(minor, &format!("{kind}-page-{number}"))
                    .values()
                    .remove(0);
                let items = item_names(&page);
                assert!(items.len() <= 2, "{minor} {kind} {number}");
                names.extend(items);
                if page["metadata"]["continue"].is_null() {
                    break;
                }
                assert!(
                    fs::exists(path(&format!(
                        "kubernetes/{minor}/api/{kind}-page-{}.txt",
                        number + 1
                    )))
                    .expect("a path")
                );
            }
            assert_eq!(names, item_names(&list), "{minor} {kind}");
        }
    }
}

#[test]
fn the_watches_show_every_kind_of_event() {
    for minor in MINORS {
        for (kind, name) in [
            ("namespaces", "Namespace"),
            ("services", "Service"),
            ("endpointslices", "EndpointSlice"),
        ] {
            let list = Request::read(minor, kind).values().remove(0);
            let watch = Request::read(minor, &format!("{kind}-watch"));
            assert_eq!(watch.status, 200, "{minor} {kind}");
            let events = watch.values();
            let kinds = types(&watch);
            assert_eq!(
                kinds.last().map(String::as_str),
                Some("BOOKMARK"),
                "{minor} {kind}: a bookmark to end"
            );
            for event in &events {
                assert_eq!(event["object"]["kind"], name, "{minor} {kind}");
                assert!(
                    version(&event["object"]) > version(&list),
                    "{minor} {kind}: after the list"
                );
            }
            for wanted in ["MODIFIED", "DELETED"] {
                assert!(
                    kinds.iter().any(|k| k == wanted),
                    "{minor} {kind}: {wanted}"
                );
            }
        }
        let churn = Request::read(minor, "churn-endpointslices-watch");
        assert!(
            churn.values().len() > 50,
            "{minor}: ten pods rolled out are many events"
        );
        assert!(
            types(&churn).iter().any(|k| k == "MODIFIED"),
            "{minor}: a slice changes with each pod"
        );
    }
}

#[test]
fn the_errors_are_the_statuses_the_server_sent() {
    for minor in MINORS {
        for (name, status, reason) in [
            ("services-forbidden", 403, "Forbidden"),
            ("endpointslices-watch-forbidden", 403, "Forbidden"),
            ("services-unauthorized", 401, "Unauthorized"),
            ("endpointslices-continue-expired", 410, "Expired"),
        ] {
            let request = Request::read(minor, name);
            let [body] = request.values().try_into().expect("one Status");
            assert_eq!(request.status, status, "{minor} {name}");
            assert_eq!(
                (&body["kind"], &body["reason"]),
                (&"Status".into(), &reason.into()),
                "{minor} {name}"
            );
            assert_eq!(body["code"], status, "{minor} {name}");
        }
        assert!(
            Request::read(minor, "services-forbidden").note.is_some(),
            "{minor}: the token is said, not kept"
        );
        // A watch on a version the server no longer has: HTTP 200 and the 410 in the stream.
        let expired = Request::read(minor, "endpointslices-watch-expired");
        let [event] = expired.values().try_into().expect("one event");
        assert_eq!(
            (expired.status, &event["type"], &event["object"]["code"]),
            (200, &"ERROR".into(), &410.into())
        );
    }
}

#[test]
fn no_credential_is_kept() {
    for minor in MINORS {
        for directory in ["api", "coredns"] {
            for entry in
                fs::read_dir(path(&format!("kubernetes/{minor}/{directory}"))).expect("a directory")
            {
                let file = entry.expect("an entry").path();
                let text = String::from_utf8_lossy(&fs::read(&file).expect("a file")).into_owned();
                for secret in [
                    "Bearer",
                    "-----BEGIN",
                    "eyJhbGci",
                    "client-key-data",
                    "certificate-authority-data",
                ] {
                    assert!(!text.contains(secret), "{}: {secret}", file.display());
                }
            }
        }
    }
}

#[test]
fn each_answer_of_coredns_asks_and_is_one() {
    for minor in MINORS {
        let answers = kubernetes::coredns(minor);
        assert!(answers.len() > 80, "{minor}: a name of each shape");
        for (stem, text) in &answers {
            let mut lines = text.lines();
            assert!(
                lines
                    .next()
                    .expect("a line")
                    .starts_with("$ dedens @127.0.0.1 -p 30053 "),
                "{minor} {stem}"
            );
            let status = lines.next().expect("a status line");
            assert!(
                status.contains("NOERROR") || status.contains("NXDOMAIN"),
                "{minor} {stem}: {status}"
            );
        }
        assert!(
            kubernetes::corefile(minor).contains("kubernetes cluster.local"),
            "{minor}"
        );
        assert!(
            kubernetes::image(minor).starts_with("registry.k8s.io/coredns/coredns:v"),
            "{minor}"
        );
    }
}

/// The answer of the capture `stem` of `minor`.
fn answer(minor: &str, stem: &str) -> Answer {
    let (_, text) = kubernetes::coredns(minor)
        .into_iter()
        .find(|(s, _)| s == stem)
        .expect("an answer");
    Answer::read(&text)
}

/// D229: two minors' answers apart only in the order of the additional section, or in the SOA serial, are the same
/// answer normalized; addresses apart are not.
#[test]
fn d229_answers_apart_in_order_and_serial_alone_are_the_same() {
    for stem in ["_sql._tcp.db.SRV", "apex.SOA", "nonexistent.A"] {
        let (old, new) = (answer(MINORS[0], stem), answer(MINORS[1], stem));
        assert_ne!(old, new, "{stem}: captured apart");
        assert_eq!(old.differences(&new), [].into(), "{stem}");
        assert_eq!(old.clone().normalized(), new.clone().normalized(), "{stem}");
    }
    let (old, new) = (
        answer(MINORS[0], "named-ports.A"),
        answer(MINORS[1], "named-ports.A"),
    );
    assert_eq!(old.differences(&new), [Part::Answer].into());
    let never_ready = answer(MINORS[0], "ptr-never-ready-0");
    assert!(!never_ready.authoritative && never_ready.authority.is_empty());
    let srv = answer(MINORS[0], "_sql._tcp.db.SRV");
    assert_eq!((srv.answer.len(), srv.additional.len()), (2, 4));
}

/// D229: `CoreDNS`'s answer to a PTR question it falls through to its upstream is the upstream's, so the live run
/// leaves its answer section out and the offline run, from the captures, does not. The answers are those of the kind
/// job of pull request 257 (job 149646058978), whose runner's resolver named the pod's address.
#[test]
fn d229_a_fallthrough_answer_section_is_compared_offline_alone() {
    let stem = "ptr-never-ready-0";
    let captured = answer(MINORS[0], stem);
    let theirs = Answer {
        rcode: Rcode::NOERROR,
        answer: vec![
            "9.0.244.10.in-addr.arpa. 30 PTR ip-10-244-0-9.us-west-2.compute.internal."
                .parse()
                .expect("a record"),
        ],
        ..captured.clone()
    };
    let ours = Answer {
        rcode: Rcode::NXDOMAIN,
        authoritative: true,
        authority: vec![
            "in-addr.arpa. 30 SOA ns.dns.cluster.local. hostmaster.cluster.local. 0 7200 1800 86400 30"
                .parse()
                .expect("a record"),
        ],
        ..captured
    };
    let wrong = |run| {
        let (theirs, ours) = (
            [(stem.to_owned(), theirs.clone())],
            [(stem.to_owned(), ours.clone())],
        );
        compare(run, &theirs.into(), &ours.into())
            .into_iter()
            .filter(|line| line.starts_with(&format!("{stem}:")))
            .collect::<Vec<_>>()
    };
    assert_eq!(wrong(Run::Live), Vec::<String>::new());
    let offline = wrong(Run::Captured);
    assert!(
        offline.len() == 1
            && offline[0].starts_with(&format!("{stem}: {{Code, Answer, Authority}} differ")),
        "{offline:?}"
    );
}

/// D229: each answer of `CoreDNS` reads as one, its sections whole.
#[test]
fn d229_each_answer_of_coredns_reads() {
    for minor in MINORS {
        for (stem, text) in kubernetes::coredns(minor) {
            let answer = Answer::read(&text);
            let records = answer.answer.len() + answer.authority.len() + answer.additional.len();
            let rows = text.lines().filter(|line| line.starts_with("  ")).count();
            assert_eq!(records, rows, "{minor} {stem}");
            assert!(answer.ede.is_empty(), "{minor} {stem}");
        }
    }
}

#[test]
fn each_object_answers_as_it_is() {
    let answer = |minor: &str, stem: &str| {
        let (_, text) = kubernetes::coredns(minor)
            .into_iter()
            .find(|(s, _)| s == stem)
            .expect("an answer");
        text
    };
    for minor in MINORS {
        for (stem, wanted) in [
            ("named-ports.A", "NOERROR"),
            (
                "_http._tcp.named-ports.SRV",
                "0 100 80 named-ports.labelled.svc.cluster.local.",
            ),
            (
                "_dns._udp.named-ports.SRV",
                "0 100 5300 named-ports.labelled.svc.cluster.local.",
            ),
            ("dual-stack.AAAA", "AAAA"),
            ("ipv6-only.A", "no records"),
            ("publish-not-ready.A", "NOERROR"),
            ("not-ready.A", "NXDOMAIN"),
            ("external-name.CNAME", "CNAME  example.com."),
            ("db-0.db.A", "NOERROR"),
            ("nonexistent.A", "NXDOMAIN"),
            ("pod-name.A", "NOERROR"),
            ("pod-name-mapped.A", "A  192.0.2.1"),
            ("pod-name-mapped.AAAA", "no records"),
            ("pod-name-endpoint.A", "A  192.0.2.1"),
            ("pod-name-no-address.A", "NXDOMAIN"),
            ("pod-name-unknown.ANY", "no records"),
            (
                "pod-name-unknown.SRV",
                "0 100 0 192-0-2-1.labelled.pod.cluster.local.",
            ),
            ("pod.A", "no records"),
            ("pod-namespace.A", "no records"),
            ("nothing.svc.SOA", "no records"),
        ] {
            assert!(
                answer(minor, stem).contains(wanted),
                "{minor} {stem}: {wanted}"
            );
        }
    }
}
