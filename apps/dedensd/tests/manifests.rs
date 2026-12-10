//! The example manifests of `deploy/kubernetes/` (D228) against what they run: the `ConfigMap`'s `dedensd.yaml` read as
//! the binary reads it, and the ports, names, users and rights the files, the image's `Containerfile` and the code
//! agree on, so that none of them rots alone.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use serde_json::Value;

/// The text of `deploy/kubernetes/<name>`, or the repository's file `name`.
fn text(name: &str) -> String {
    let path = format!("{}/../../{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).expect("the file is in the repository")
}

/// The documents of the YAML file `deploy/kubernetes/<name>`.
fn documents(name: &str) -> Vec<Value> {
    serde_saphyr::from_multiple(&text(&format!("deploy/kubernetes/{name}")))
        .expect("the manifest is YAML")
}

/// The one document of `kind` in `name`.
fn one(name: &str, kind: &str) -> Value {
    let mut found = documents(name)
        .into_iter()
        .filter(|document| document["kind"] == kind);
    let document = found.next().expect("the file holds the kind");
    assert!(found.next().is_none(), "{name} has two of {kind}");
    document
}

/// The configuration of the `ConfigMap`, as text.
fn config_text() -> String {
    one("config.yaml", "ConfigMap")["data"]["dedensd.yaml"]
        .as_str()
        .expect("`dedensd.yaml` is text")
        .to_owned()
}

/// The configuration of the `ConfigMap`, as a document.
fn config() -> Value {
    serde_saphyr::from_str(&config_text()).expect("the configuration is YAML")
}

/// `value` as a port number.
fn port(value: &Value) -> u16 {
    u16::try_from(value.as_u64().expect("a number")).expect("a port")
}

/// `value`, a list, as its strings.
fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .expect("a list")
        .iter()
        .map(|item| item.as_str().expect("a string"))
        .collect()
}

/// The container of the Deployment.
fn container() -> Value {
    let deployment = one("deployment.yaml", "Deployment");
    let containers = deployment["spec"]["template"]["spec"]["containers"]
        .as_array()
        .expect("containers");
    assert_eq!(containers.len(), 1, "one container");
    containers[0].clone()
}

/// The pod template's spec.
fn pod() -> Value {
    one("deployment.yaml", "Deployment")["spec"]["template"]["spec"].clone()
}

/// The (name, protocol, port) of each port the container declares.
fn container_ports() -> BTreeSet<(String, String, u16)> {
    container()["ports"]
        .as_array()
        .expect("ports")
        .iter()
        .map(|declared| {
            (
                declared["name"].as_str().expect("named").to_owned(),
                declared["protocol"].as_str().expect("protocol").to_owned(),
                port(&declared["containerPort"]),
            )
        })
        .collect()
}

/// The configuration is one `dedensd` reads and builds, whatever its keys say of the cluster, and it names no file
/// that the container lacks.
#[test]
fn the_config_map_is_a_configuration_dedensd_reads() {
    dedensd::read_config(&config_text(), |_| None).expect("the binary reads it");
    let configuration = config();
    assert_eq!(
        configuration["kubernetes"],
        serde_json::json!({}),
        "no kubeconfig: the ServiceAccount's token and CA (D226)"
    );
    let zones = &configuration["stages"]["zones"]["zones"];
    let reverse = zones
        .as_array()
        .expect("zones")
        .iter()
        .find_map(|zone| zone["kubernetes"]["reverse_of"].as_str())
        .expect("a reverse zone");
    assert_eq!(
        zones[0]["name"], reverse,
        "the reverse zones are the domain's"
    );
}

/// The container declares the ports the configuration listens on, the probes name the health one, and each Service
/// reaches a port that exists, by name, in the protocol it carries.
#[test]
fn the_pod_listens_where_the_configuration_does() {
    let configuration = config();
    let listen: BTreeSet<u16> = strings(&configuration["listen"])
        .into_iter()
        .map(|address| address.parse::<SocketAddr>().expect("an address").port())
        .collect();
    let health = configuration["health"]
        .as_str()
        .expect("a health address")
        .parse::<SocketAddr>()
        .expect("an address")
        .port();
    assert_eq!(listen.len(), 1, "one port for both families");
    let dns = *listen.first().expect("a port");
    let ports = container_ports();
    let expected = BTreeSet::from([
        ("dns".to_owned(), "UDP".to_owned(), dns),
        ("dns-tcp".to_owned(), "TCP".to_owned(), dns),
        ("health".to_owned(), "TCP".to_owned(), health),
    ]);
    assert_eq!(ports, expected);

    let container = container();
    for probe in ["readinessProbe", "livenessProbe", "startupProbe"] {
        assert_eq!(container[probe]["httpGet"]["port"], "health", "{probe}");
    }
    assert_eq!(container["readinessProbe"]["httpGet"]["path"], "/readyz");
    assert_eq!(container["startupProbe"]["httpGet"]["path"], "/readyz");
    assert_eq!(container["livenessProbe"]["httpGet"]["path"], "/livez");

    for service in documents("service.yaml") {
        for declared in service["spec"]["ports"].as_array().expect("ports") {
            let target = &declared["targetPort"];
            let protocol = declared["protocol"].as_str().expect("protocol");
            let reached = ports
                .iter()
                .find(|(name, carried, _)| *target == name.as_str() && carried == protocol);
            let (_, _, number) =
                reached.unwrap_or_else(|| panic!("{} reaches no container port", declared["name"]));
            if service["spec"]["clusterIP"] == "None" {
                assert_eq!(
                    port(&declared["port"]),
                    *number,
                    "a pod's address is asked at the port"
                );
            } else {
                assert_eq!(port(&declared["port"]), 53, "clients ask port 53");
            }
        }
    }
}

/// The pod passes Pod Security "restricted", enforced on its namespace, as the user the image runs as, and writes
/// nowhere (D228).
#[test]
fn the_pod_passes_pod_security_restricted() {
    let namespace = one("namespace.yaml", "Namespace");
    for mode in ["enforce", "audit", "warn"] {
        assert_eq!(
            namespace["metadata"]["labels"][format!("pod-security.kubernetes.io/{mode}")],
            "restricted",
            "{mode}"
        );
    }
    let user = text("Containerfile")
        .lines()
        .find_map(|line| line.strip_prefix("USER ").map(str::to_owned))
        .expect("the image names its user");
    let (uid, gid) = user.split_once(':').expect("a user and a group");
    let pod = pod();
    let security = &pod["securityContext"];
    assert_eq!(security["runAsNonRoot"], true);
    assert_eq!(security["runAsUser"].to_string(), uid);
    assert_eq!(security["runAsGroup"].to_string(), gid);
    assert_eq!(security["fsGroup"].to_string(), gid, "files of volumes");
    assert_eq!(security["seccompProfile"]["type"], "RuntimeDefault");
    let security = &container()["securityContext"];
    assert_eq!(security["allowPrivilegeEscalation"], false);
    assert_eq!(security["readOnlyRootFilesystem"], true);
    assert_eq!(security["capabilities"]["drop"], serde_json::json!(["ALL"]));
    assert!(security["capabilities"]["add"].is_null(), "no capability");
    for refused in ["hostNetwork", "hostPID", "hostIPC"] {
        assert!(pod[refused].is_null(), "{refused}");
    }
    assert_eq!(
        pod["automountServiceAccountToken"], true,
        "the token of D226"
    );
}

/// The `ConfigMap` is mounted where the image's entrypoint reads its configuration, and the namespace of `ns_service`
/// holds the Service it names.
#[test]
fn the_config_is_mounted_where_the_image_reads_it() {
    let containerfile = text("Containerfile");
    let entrypoint = containerfile
        .lines()
        .find(|line| line.starts_with("ENTRYPOINT"))
        .expect("an entrypoint");
    let container = container();
    let mount = &container["volumeMounts"][0];
    let volume = &pod()["volumes"][0];
    let path = format!(
        "{}/{}",
        mount["mountPath"].as_str().expect("a path"),
        volume["configMap"]["items"][0]["path"]
            .as_str()
            .expect("a file")
    );
    assert!(entrypoint.contains(&path), "{entrypoint} reads {path}");
    assert_eq!(mount["name"], volume["name"]);
    assert_eq!(
        volume["configMap"]["name"],
        one("config.yaml", "ConfigMap")["metadata"]["name"]
    );
    assert_eq!(volume["configMap"]["items"][0]["key"], "dedensd.yaml");

    let ns_service = &config()["stages"]["zones"]["zones"][0]["kubernetes"]["ns_service"];
    let service = documents("service.yaml")
        .into_iter()
        .find(|service| service["metadata"]["name"] == ns_service["name"])
        .expect("`ns_service` names a Service of service.yaml");
    assert_eq!(ns_service["namespace"], service["metadata"]["namespace"]);
    assert_eq!(
        service["metadata"]["namespace"],
        one("namespace.yaml", "Namespace")["metadata"]["name"]
    );
    assert!(
        service["spec"]["clusterIP"].is_null(),
        "`ns_service`'s address is a ClusterIP"
    );
}

/// The `ServiceAccount` of the pod may list and watch the Services, Namespaces and `EndpointSlices` that D226's watches
/// read, and nothing else.
#[test]
fn the_service_account_may_list_and_watch_what_the_source_mirrors() {
    let role = one("rbac.yaml", "ClusterRole");
    let rules: BTreeSet<(String, String, Vec<String>)> = role["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .flat_map(|rule| {
            let groups = strings(&rule["apiGroups"]);
            let resources = strings(&rule["resources"]);
            let verbs: Vec<String> = strings(&rule["verbs"])
                .into_iter()
                .map(str::to_owned)
                .collect();
            groups
                .into_iter()
                .flat_map(|group| {
                    let verbs = verbs.clone();
                    resources
                        .iter()
                        .map(move |resource| {
                            (group.to_owned(), (*resource).to_owned(), verbs.clone())
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let verbs = vec!["list".to_owned(), "watch".to_owned()];
    assert_eq!(
        rules,
        BTreeSet::from([
            (String::new(), "namespaces".to_owned(), verbs.clone()),
            (String::new(), "services".to_owned(), verbs.clone()),
            (
                "discovery.k8s.io".to_owned(),
                "endpointslices".to_owned(),
                verbs
            ),
        ])
    );

    let account = one("rbac.yaml", "ServiceAccount");
    let binding = one("rbac.yaml", "ClusterRoleBinding");
    assert_eq!(binding["roleRef"]["kind"], "ClusterRole");
    assert_eq!(binding["roleRef"]["name"], role["metadata"]["name"]);
    let subject = &binding["subjects"][0];
    assert_eq!(subject["kind"], "ServiceAccount");
    assert_eq!(subject["name"], account["metadata"]["name"]);
    assert_eq!(subject["namespace"], account["metadata"]["namespace"]);
    assert_eq!(pod()["serviceAccountName"], account["metadata"]["name"]);
}

/// The Deployment, the Services and the disruption budget select the same pods, and the `NetworkPolicy` admits the
/// ports the pods listen on: the DNS ones from anywhere, the health one from a network.
#[test]
fn the_selectors_and_the_network_policy_agree_with_the_pods() {
    let deployment = one("deployment.yaml", "Deployment");
    let labels = &deployment["spec"]["selector"]["matchLabels"];
    assert_eq!(
        &deployment["spec"]["template"]["metadata"]["labels"],
        labels
    );
    for service in documents("service.yaml") {
        assert_eq!(&service["spec"]["selector"], labels);
    }
    assert_eq!(
        &one("deployment.yaml", "PodDisruptionBudget")["spec"]["selector"]["matchLabels"],
        labels
    );
    let policy = one("networkpolicy.yaml", "NetworkPolicy");
    assert_eq!(&policy["spec"]["podSelector"]["matchLabels"], labels);

    let ports = container_ports();
    let number = |name: &str| {
        ports
            .iter()
            .find(|(declared, _, _)| declared == name)
            .map(|(_, _, number)| *number)
            .expect("a declared port")
    };
    let rules = policy["spec"]["ingress"].as_array().expect("ingress");
    assert_eq!(rules.len(), 2);
    let admitted = |rule: &Value| -> BTreeSet<(String, u16)> {
        rule["ports"]
            .as_array()
            .expect("ports")
            .iter()
            .map(|admitted| {
                (
                    admitted["protocol"].as_str().expect("protocol").to_owned(),
                    port(&admitted["port"]),
                )
            })
            .collect()
    };
    assert!(rules[0]["from"].is_null(), "DNS from anywhere");
    assert_eq!(
        admitted(&rules[0]),
        BTreeSet::from([
            ("UDP".to_owned(), number("dns")),
            ("TCP".to_owned(), number("dns-tcp"))
        ])
    );
    assert!(
        rules[1]["from"][0]["ipBlock"]["cidr"].is_string(),
        "health from a network"
    );
    assert_eq!(
        admitted(&rules[1]),
        BTreeSet::from([("TCP".to_owned(), number("health"))])
    );
}

/// `kubectl apply -k` applies every file but the `NetworkPolicy`, which wants the subnet of the nodes.
#[test]
fn the_kustomization_lists_every_file_but_the_network_policy() {
    let listed: BTreeSet<String> = strings(&documents("kustomization.yaml")[0]["resources"])
        .into_iter()
        .map(str::to_owned)
        .collect();
    let directory = format!("{}/../../deploy/kubernetes", env!("CARGO_MANIFEST_DIR"));
    let files: BTreeSet<String> = std::fs::read_dir(directory)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("yaml"))
                && name != "kustomization.yaml"
                && name != "networkpolicy.yaml"
        })
        .collect();
    assert_eq!(listed, files);
}
