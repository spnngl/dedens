//! The swap of a cluster domain's version (D227): a `dedensd` serving 10 000 and 50 000 Services from a loopback API
//! server (`tests/util/kubernetes.rs`), each sample a watched change of one Service's cluster IP, timed from the
//! event released to the new address answered over UDP: the debounce's quiet (30 ms, D231), the version spliced from
//! the last with its changes, kept for IXFR (D231, `dedens-bench`'s `kubernetes` bench `build_next`), and the swap,
//! the reload thread's wake (D227: the pipeline built again from the text last read). The swap alone, from the
//! "Kubernetes zone built" event to the "reloaded" one, and the resident set after the lists and after the changes,
//! are printed after the samples.
//!
//! The objects are step 01's captures renamed, as `dedens-bench`'s `kubernetes` bench makes them: a `ClusterIP`
//! Service with two named ports (`labelled/named-ports`), one in ten headless (`labelled/db`), each with a slice of 3
//! ready endpoints, 100 Services a namespace, the PTR records in `10.in-addr.arpa.`; without their `managedFields`,
//! which the source reads nothing of. Run with `cargo bench -p dedensd --bench kubernetes`; numbers go to
//! `docs/benchmarks.md`.

#[path = "../tests/util/kubernetes.rs"]
#[expect(dead_code, reason = "the bench uses part of the tests' API server")]
mod kubernetes;
#[path = "../tests/util/server.rs"]
#[expect(dead_code, reason = "the bench uses part of the tests' harness")]
mod server;

use std::net::UdpSocket;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use dedens_proto::{Message, Question, RecordType};
use dedens_testkit::certificates::certificates;
use dedens_testkit::kubernetes::Request;
use dedensd::kubernetes::Resource;
use divan::Bencher;
use kubernetes::{Api, Reply, Watches, capture, kubeconfig, tls};
use serde_json::{Value, json};
use server::Server;

fn main() {
    divan::main();
}

/// The Service each sample changes: the second, a `ClusterIP` one.
const CHANGED: &str = "s1.ns0.svc.cluster.local.";

/// The wait before each sample: past the pause after a build (`Debounce::pause`, max(1 s, the build)).
const PAUSE: Duration = Duration::from_millis(1500);

/// The `n`th address of the `/16` whose second byte is `second`, counting into the next ones.
fn address(second: usize, n: usize) -> String {
    let [d, c, b, ..] = n.to_le_bytes();
    let b = usize::from(b) + second;
    format!("10.{b}.{c}.{d}")
}

/// The items of the list capture `name`, without their `managedFields`.
fn items(name: &str) -> Vec<Value> {
    let mut list: Value = serde_json::from_slice(&capture(name).body).expect("a list");
    let mut items = list["items"].take();
    let items = items.as_array_mut().expect("items");
    for item in &mut *items {
        if let Some(metadata) = item["metadata"].as_object_mut() {
            metadata.remove("managedFields");
        }
    }
    items.clone()
}

/// The item named `name` of `items`.
fn named(items: &[Value], name: &str) -> Value {
    (items.iter())
        .find(|item| item["metadata"]["name"] == name)
        .expect("the item")
        .clone()
}

/// The IPv4 slice of the Service `service` among `slices`: a slice's name is generated.
fn ipv4_slice(slices: &[Value], service: &str) -> Value {
    (slices.iter())
        .find(|slice| {
            slice["metadata"]["labels"]["kubernetes.io/service-name"] == service
                && slice["addressType"] == "IPv4"
        })
        .expect("the slice")
        .clone()
}

/// A list response of `items`, at the resource version 1000.
fn list(name: &str, items: &[Value]) -> Request {
    let body = json!({"kind": "List", "apiVersion": "v1", "metadata": {"resourceVersion": "1000"}, "items": items});
    Request {
        name: name.to_owned(),
        request: String::new(),
        status: 200,
        content_type: "application/json".to_owned(),
        note: None,
        body: serde_json::to_vec(&body).expect("JSON"),
    }
}

/// The lists of `count` Services, their slices and namespaces; and the Service [`CHANGED`].
fn lists(count: usize) -> ([Request; 3], Value) {
    let (services, slices, namespaces) = (
        items("services"),
        items("endpointslices"),
        items("namespaces"),
    );
    let (cluster, headless) = (named(&services, "named-ports"), named(&services, "db"));
    let (cluster_slice, headless_slice) = (
        ipv4_slice(&slices, "named-ports"),
        ipv4_slice(&slices, "db"),
    );
    let namespace = named(&namespaces, "plain");
    let (mut services, mut slices, mut namespaces) = (Vec::new(), Vec::new(), Vec::new());
    for n in 0..count {
        let (namespace_name, name) = (format!("ns{}", n / 100), format!("s{n}"));
        let is_headless = n % 10 == 0;
        let mut service = if is_headless {
            headless.clone()
        } else {
            cluster.clone()
        };
        service["metadata"]["namespace"] = json!(namespace_name);
        service["metadata"]["name"] = json!(name);
        if !is_headless {
            let ip = address(96, n);
            service["spec"]["clusterIP"] = json!(ip);
            service["spec"]["clusterIPs"] = json!([ip]);
        }
        services.push(service);
        let mut slice = if is_headless {
            headless_slice.clone()
        } else {
            cluster_slice.clone()
        };
        slice["metadata"]["namespace"] = json!(namespace_name);
        slice["metadata"]["name"] = json!(format!("{name}-x"));
        slice["metadata"]["labels"]["kubernetes.io/service-name"] = json!(name);
        let first = slice["endpoints"][0].clone();
        slice["endpoints"] = (0..3)
            .map(|k| {
                let mut endpoint = first.clone();
                endpoint["addresses"] = json!([address(128, 3 * n + k)]);
                endpoint["hostname"] = json!(format!("p{k}"));
                endpoint["targetRef"]["name"] = json!(format!("{name}-p{k}"));
                endpoint
            })
            .collect();
        slices.push(slice);
        if n % 100 == 0 {
            let mut namespace = namespace.clone();
            namespace["metadata"]["name"] = json!(namespace_name);
            namespaces.push(namespace);
        }
    }
    let changed = services[1].clone();
    (
        [
            list("services", &services),
            list("endpointslices", &slices),
            list("namespaces", &namespaces),
        ],
        changed,
    )
}

/// The watch event of the `n`th change: the Service [`CHANGED`] at a cluster IP of its own.
fn event(changed: &Value, n: usize) -> Vec<u8> {
    let mut service = changed.clone();
    let ip = address(200, n);
    service["spec"]["clusterIP"] = json!(ip);
    service["spec"]["clusterIPs"] = json!([ip]);
    service["metadata"]["resourceVersion"] = json!((1001 + n).to_string());
    let mut line =
        serde_json::to_vec(&json!({"type": "MODIFIED", "object": service})).expect("JSON");
    line.push(b'\n');
    line
}

/// The address `socket`'s server answers for [`CHANGED`], if one.
fn answered(socket: &UdpSocket) -> Option<String> {
    let query = Message::query(
        1,
        Question::new(CHANGED.parse().expect("a name"), RecordType::A),
    );
    socket
        .send(&query.to_vec().expect("a query fits"))
        .expect("sent");
    let mut reply = [0; 512];
    let len = socket.recv(&mut reply).ok()?;
    let reply = Message::decode(&reply[..len]).ok()?.message;
    let record = reply.answer.first()?.to_string();
    record.rsplit('\t').next().map(str::to_owned)
}

/// The resident set of the process `pid`, in KiB.
fn resident(pid: u32) -> String {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .expect("ps runs");
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// The seconds into its day of an event's RFC 3339 `timestamp`.
fn seconds(event: &Value) -> f64 {
    let timestamp = event["timestamp"].as_str().expect("a timestamp");
    let time = timestamp
        .split_once('T')
        .expect("a time")
        .1
        .trim_end_matches('Z');
    let mut parts = time
        .split(':')
        .map(|part| part.parse::<f64>().expect("a number"));
    let (hours, minutes, seconds) = (
        parts.next().expect("hours"),
        parts.next().expect("minutes"),
        parts.next().expect("seconds"),
    );
    (hours * 60.0 + minutes) * 60.0 + seconds
}

/// The time from a change of the Service watched to its new address answered.
#[divan::bench(args = [10_000, 50_000], sample_count = 10, sample_size = 1)]
fn swap(bencher: Bencher<'_, '_>, count: usize) {
    let (lists, changed) = lists(count);
    let released = Arc::new(AtomicUsize::new(0));
    let (ca, client) = (certificates(), certificates());
    let (watches, open) = (Watches::default(), Arc::clone(&released));
    let api = Api::start(tls(&ca, Some(&client.ca)), move |seen| {
        match (seen.watch(), seen.resource()) {
            (false, Resource::Services) => Reply::Whole(lists[0].clone()),
            (false, Resource::EndpointSlices) => Reply::Whole(lists[1].clone()),
            (false, Resource::Namespaces) => Reply::Whole(lists[2].clone()),
            (true, Resource::Services) => {
                let n = watches.next(Resource::Services);
                while open.load(Ordering::Relaxed) <= n {
                    thread::sleep(Duration::from_millis(1));
                }
                Reply::Closed(event(&changed, n))
            }
            (true, _) => Reply::Held,
        }
    });
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("kubeconfig");
    std::fs::write(&path, kubeconfig(api.addr, &ca, &client)).expect("the kubeconfig written");
    let mut server = Server::configured(|listen| {
        format!(
            "listen: ['{listen}']\nkubernetes:\n  kubeconfig: '{}'\n  context: kind-dedens\npipeline: [zones]\n\
             stages:\n  zones:\n    type: authoritative\n    zones:\n\
             \x20     - {{name: cluster.local, kubernetes: {{}}, transfer: [{{networks: ['127.0.0.0/8']}}]}}\n\
             \x20     - {{name: 10.in-addr.arpa, kubernetes: {{reverse_of: cluster.local}}}}\n",
            path.display()
        )
    });
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bound");
    socket.connect(server.addr).expect("connected");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a timeout");
    server.event("Kubernetes zone built").expect("built");
    server.event("reloaded").expect("served");
    let start = Instant::now();
    while answered(&socket) != Some(address(96, 1)) {
        assert!(start.elapsed() < Duration::from_secs(120), "never served");
        thread::sleep(Duration::from_millis(10));
    }
    let listed = resident(server.pid());
    let next = AtomicUsize::new(0);
    bencher
        .with_inputs(|| {
            thread::sleep(PAUSE);
            next.fetch_add(1, Ordering::Relaxed)
        })
        .bench_local_values(|n| {
            released.store(n + 1, Ordering::Relaxed);
            let wanted = Some(address(200, n));
            while answered(&socket) != wanted {}
        });
    let mut swaps: Vec<f64> = (0..next.load(Ordering::Relaxed))
        .map(|_| {
            let built = server.event("Kubernetes zone built").expect("built");
            let reloaded = server.event("reloaded").expect("served");
            (seconds(&reloaded) - seconds(&built)) * 1000.0
        })
        .collect();
    swaps.sort_by(f64::total_cmp);
    eprintln!(
        "{count} Services: swap (built to reloaded) median {:.1} ms, max {:.1} ms; resident set {listed} KiB \
         listed, {} KiB after {} changes",
        swaps[swaps.len() / 2],
        swaps[swaps.len() - 1],
        resident(server.pid()),
        swaps.len(),
    );
}
