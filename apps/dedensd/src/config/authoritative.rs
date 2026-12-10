//! An `authoritative` stage, as written and built (D208): the zones it serves, each a name and the file holding it
//! in the presentation format (RFC 1035 §5), kept across reloads while their files stay (D120), or the primaries
//! it is transferred from, a secondary zone (D215), or the cluster domain a Kubernetes source builds and its reverse
//! zones (D227), and its access lists: who may transfer it, notify the server or update it, by network and TSIG key
//! (D211).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, anyhow, bail, ensure};
use dedens_proto::{Name, Question, RecordType};
use dedens_server::{
    Action, Authoritative, Grant, Network, Owner, OwnerMatch, Scope, Stage, ZoneAccess,
};
use dedens_tsig::Key;
use dedens_zone::End;
use serde::Deserialize;

use super::Downloads;
use super::cluster::{KubernetesFile, cluster};
use super::tsig::Keys;
use crate::lists::Store;
use crate::notify::{Notification, Target};
use crate::secondary::{self, Primary, Secondary};
use crate::zones::State;

/// The most zones an `authoritative` stage serves: 10 000 (D115). Each is a file read and stamped at every reload
/// (D120), and a line of the configuration; past that, a catalog of zones (RFC 9432) is the tool, which the
/// configuration lacks. Knot, NSD and BIND bound none: NSD serves millions from its `zonelist`, added at run time.
pub(super) const MAX_ZONES: usize = 10_000;

/// The most networks an access list of a zone holds, its lines together: 1000 (D115). A transfer, NOTIFY or
/// UPDATE walks them all; a zone has a few secondaries, primaries and updaters. Knot, NSD and BIND bound none.
pub(super) const MAX_LIST_NETWORKS: usize = 1000;

/// An `authoritative` stage's settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthoritativeFile {
    zones: Vec<ZoneFile>,
}

impl AuthoritativeFile {
    /// Whether a zone takes updates: its `update` list is not empty (D216).
    pub(super) fn updates(&self) -> bool {
        self.zones.iter().any(|zone| !zone.update.is_empty())
    }
}

/// A zone, as written: its apex, `name`, and one of the `file` it is read from, `$INCLUDE` reading files in the
/// directory of `file` or below it, the `secondary` settings it is transferred with, and the `kubernetes` settings it
/// is built with. Its access lists permit nothing unless written (RFC 5936 §5).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneFile {
    name: Domain,
    file: Option<PathBuf>,
    secondary: Option<SecondaryFile>,
    kubernetes: Option<KubernetesFile>,
    /// Who may transfer the zone, AXFR or IXFR.
    #[serde(default)]
    transfer: Vec<GrantFile>,
    /// Who may notify the server of a change to the zone.
    #[serde(default)]
    notify: Vec<GrantFile>,
    /// Whom the server notifies of a change to the zone (D217), up to [`MAX_NOTIFY_TARGETS`].
    #[serde(default)]
    notify_to: Vec<RemoteFile>,
    /// Who may update the zone, and what.
    #[serde(default)]
    update: Vec<UpdateFile>,
}

/// A line of an access list, as written: the clients in one of `networks` whose requests are signed with `key`,
/// one of `keys`, or unsigned without it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFile {
    networks: Vec<Network>,
    key: Option<Domain>,
}

/// A secondary zone's settings, as written (D215).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecondaryFile {
    /// Asked in order, up to [`MAX_PRIMARIES`].
    primaries: Vec<RemoteFile>,
}

/// A primary of a secondary zone or a server notified of a zone's changes, as written: its address, and the key of
/// `keys` signing what goes to it, if any.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteFile {
    address: Address,
    key: Option<Domain>,
}

/// The most primaries of a secondary zone: 16 (D115). A refresh asks them in turn, each up to the 10 s of an SOA
/// query (D210), so they bound how long a refresh takes to fail; a zone has a few primaries. Knot, NSD and BIND
/// bound none.
const MAX_PRIMARIES: usize = 16;

/// The most servers notified of a zone's changes: 16 (D115), NSD's `NOTIFY_CONCURRENT_MAX` (`xfrd-notify.h`), the
/// targets of a zone it sends to at once, so that they all are; a zone has a few secondaries. Knot, NSD and BIND
/// bound none.
const MAX_NOTIFY_TARGETS: usize = 16;

/// What the zones of the configuration built ask of other servers: the secondary zones transferred from their
/// primaries (D215), the versions to notify targets of (D217), and the cluster domain built from a Kubernetes API
/// server (D227).
#[derive(Debug, Default)]
pub(crate) struct Peers {
    pub(crate) secondaries: Vec<Secondary>,
    pub(crate) notifications: Vec<Notification>,
    pub(crate) cluster: Option<crate::kubernetes::ClusterDomain>,
}

/// A server's address: an IP address and port, or an IP address, on port 53; neither the port 0 nor the
/// unspecified address, which no server answers on.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Address(SocketAddr);

impl TryFrom<String> for Address {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let address: SocketAddr = (text.parse())
            .or_else(|_| text.parse().map(|ip: IpAddr| SocketAddr::new(ip, 53)))
            .map_err(|_| format!("`{text}` is not an IP address, with a port or not"))?;
        if address.port() == 0 || address.ip().is_unspecified() {
            return Err(format!("`{text}` is port 0 or the unspecified address"));
        }
        Ok(Self(address))
    }
}

/// A line of the `update` list, as written (D216): a [`GrantFile`] whose `key` is required, an UPDATE being signed
/// (RFC 3007 §3.1), and the limits of Knot's `update-type`, `update-owner`, `update-owner-match` and
/// `update-owner-name` (`src/knot/updates/acl.c`): without them the line permits every change of the zone.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateFile {
    networks: Vec<Network>,
    key: Option<Domain>,
    /// The types of the records the update may change, each as written (`TXT`); a deletion of a name, whose type
    /// is ANY, needs `ANY` listed.
    #[serde(default)]
    types: Vec<String>,
    /// Whose names the records changed are at.
    owner: Option<OwnerFile>,
    /// How a record's owner stands to the names of `owner`; `sub-or-equal` unless written.
    owner_match: Option<MatchFile>,
    /// The names of `owner: name`: absolute (a trailing dot), or relative to the zone.
    #[serde(default)]
    owner_names: Vec<String>,
}

/// What `owner` names, as written.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum OwnerFile {
    /// The name of the TSIG key.
    Key,
    /// The zone's apex.
    Zone,
    /// The names of `owner_names`.
    Name,
}

/// How the owner stands to the names, as written.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum MatchFile {
    SubOrEqual,
    Equal,
    Sub,
    Pattern,
}

/// A domain name in presentation format: a zone's apex, a key's name.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub(super) struct Domain(pub(super) Name<'static>);

impl TryFrom<String> for Domain {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
            .map(Self)
            .map_err(|error| format!("`{text}` is not a name: {error}"))
    }
}

/// The `authoritative` stage `name` of `file`, its zones from `store`, its secondary zones' versions too, their
/// settings added to `peers` with the versions to notify, the keys of its access lists, primaries and targets
/// from `keys`; a primary zone with an `update` list kept in `downloads.state_dir` (D216). A secondary zone without
/// a version is answered SERVFAIL (D215), and notifies no one; a `kubernetes` zone too, with EDE 14 (D227), its
/// settings added to `peers`.
///
/// # Errors
///
/// No zone, or more than [`MAX_ZONES`]; a zone given twice; a zone with not one of `file`, `secondary` and
/// `kubernetes`, with no primary or more than [`MAX_PRIMARIES`]; a secondary or `kubernetes` zone with an `update`
/// list; a cluster domain another stage has, or `kubernetes` settings refused ([`cluster`]); a zone that does not
/// load, at the start or new to the configuration (a zone served keeps its last version, D55); an access list line
/// without a network or with a key not in `keys`, a list of more than [`MAX_LIST_NETWORKS`] networks; more than
/// [`MAX_NOTIFY_TARGETS`] targets, or one with a key not in `keys`.
pub(super) fn authoritative(
    name: &str,
    file: &AuthoritativeFile,
    keys: &Keys,
    (downloads, store, peers): (&mut Downloads, &mut Store, &mut Peers),
) -> anyhow::Result<Stage> {
    let count = file.zones.len();
    ensure!(count > 0, "stage `{name}`: `zones` is empty");
    ensure!(
        count <= MAX_ZONES,
        "stage `{name}`: `zones` lists {count} zones, over {MAX_ZONES}"
    );
    add_cluster(name, file, peers)?;
    let mut zones = Vec::with_capacity(count);
    let mut histories = Vec::with_capacity(count);
    let mut unavailable = Vec::new();
    let mut not_ready = Vec::new();
    let mut clusters = Vec::new();
    for zone in &file.zones {
        let context = || format!("stage `{name}`, zone `{}`", zone.name.0);
        // Before the lists, whose own errors would hide it.
        ensure!(
            zone.secondary.is_none() || zone.update.is_empty(),
            "{}: a secondary zone takes no `update`, UPDATE is refused (D215)",
            context()
        );
        ensure!(
            zone.kubernetes.is_none() || zone.update.is_empty(),
            "{}: a `kubernetes` zone takes no `update`, UPDATE is refused (D227)",
            context()
        );
        let access = access(zone, keys).with_context(context)?;
        let targets = targets(zone, keys).with_context(context)?;
        let apex = &zone.name.0;
        let version = match (&zone.file, &zone.secondary, &zone.kubernetes) {
            (Some(path), None, None) => {
                let dir = secondary::zone_dir(&downloads.state_dir, apex);
                let state = State {
                    dir,
                    updatable: !zone.update.is_empty(),
                };
                let loaded = (store.zones)
                    .zone(apex, path, state)
                    .with_context(context)?;
                histories.push((apex, store.zones.history(apex, path)));
                zones.push((Arc::clone(&loaded), access));
                Some(loaded)
            }
            (None, Some(secondary), None) => {
                let primaries = primaries(secondary, keys).with_context(context)?;
                peers.secondaries.push(Secondary {
                    apex: apex.clone(),
                    primaries,
                });
                let version = store.zones.secondary(apex);
                match &version {
                    Some(version) => zones.push((Arc::clone(version), access)),
                    None => unavailable.push((apex.clone(), access)),
                }
                version
            }
            (None, None, Some(_)) => {
                // The `pods` apply here, to the version served: a reload changing them restarts nothing (D227).
                let pods = peers.cluster.as_ref().map(|cluster| cluster.pods);
                if let Some((version, history, cluster)) =
                    pods.and_then(|pods| store.zones.generated(apex, pods))
                {
                    histories.push((apex, history));
                    clusters.extend(cluster.map(|cluster| (apex, cluster)));
                    zones.push((Arc::clone(&version), access));
                    Some(version)
                } else {
                    not_ready.push((apex.clone(), access));
                    None
                }
            }
            _ => bail!(
                "{}: give one of `file`, `secondary` and `kubernetes`",
                context()
            ),
        };
        if let Some(version) = version.filter(|_| !targets.is_empty()) {
            (peers.notifications).push(Notification::new(&version, targets));
        }
    }
    let mut stage = (Authoritative::guarded(zones))
        .and_then(|stage| stage.with_unavailable(unavailable))
        .and_then(|stage| stage.with_not_ready(not_ready))
        .with_context(|| format!("stage `{name}`"))?;
    for (apex, cluster) in clusters {
        stage = (stage.with_cluster(apex, cluster))
            .with_context(|| format!("stage `{name}`, zone `{apex}`"))?;
    }
    let stage = (histories.into_iter()).fold(stage, |stage, (apex, history)| {
        stage.with_history(apex, history)
    });
    warn_undelegated(&stage);
    Ok(Stage::Authoritative(stage))
}

/// Adds to `peers` the cluster domain of the stage `name` written in `file`, if any.
fn add_cluster(name: &str, file: &AuthoritativeFile, peers: &mut Peers) -> anyhow::Result<()> {
    let generated = (file.zones.iter()).filter_map(|zone| {
        let kubernetes = zone.kubernetes.as_ref()?;
        Some((&zone.name.0, kubernetes, !zone.transfer.is_empty()))
    });
    let Some(domain) = cluster(name, generated)? else {
        return Ok(());
    };
    if let Some(other) = &peers.cluster {
        bail!(
            "stage `{name}`: cluster domain `{}`, after `{}` of another stage: one a process (D227)",
            domain.settings.zone,
            other.settings.zone
        );
    }
    peers.cluster = Some(domain);
    Ok(())
}

/// The servers `zone` notifies, their keys from `keys`.
fn targets(zone: &ZoneFile, keys: &Keys) -> anyhow::Result<Vec<Target>> {
    let count = zone.notify_to.len();
    ensure!(
        count <= MAX_NOTIFY_TARGETS,
        "`notify_to` lists {count}, over {MAX_NOTIFY_TARGETS}"
    );
    (zone.notify_to.iter())
        .map(|target| {
            let (address, key) = remote(target, keys, "notify_to")?;
            Ok(Target { address, key })
        })
        .collect()
}

/// The primaries of `secondary`, their keys from `keys`.
fn primaries(secondary: &SecondaryFile, keys: &Keys) -> anyhow::Result<Vec<Primary>> {
    let count = secondary.primaries.len();
    ensure!(count > 0, "`secondary`: `primaries` is empty");
    ensure!(
        count <= MAX_PRIMARIES,
        "`secondary`: `primaries` lists {count}, over {MAX_PRIMARIES}"
    );
    (secondary.primaries.iter())
        .map(|primary| {
            let (address, key) = remote(primary, keys, "primaries")?;
            Ok(Primary { address, key })
        })
        .collect()
}

/// The address of `remote` and its key from `keys`, if any, `setting` naming its list.
fn remote(
    remote: &RemoteFile,
    keys: &Keys,
    setting: &str,
) -> anyhow::Result<(SocketAddr, Option<Key>)> {
    let key = match &remote.key {
        None => None,
        Some(name) => Some(key(keys, name, setting)?.clone()),
    };
    Ok((remote.address.0, key))
}

/// The key `name` of `keys`, which `setting` names.
fn key<'a>(keys: &'a Keys, name: &Domain, setting: &str) -> anyhow::Result<&'a Key> {
    match keys.ring.get(&name.0) {
        Some(key) => Ok(key),
        None if keys.skipped(&name.0) => bail!(
            "`{setting}`: key `{}` is not read: a key added or changed takes a restart",
            name.0
        ),
        None => bail!("`{setting}`: key `{}` is not in `keys`", name.0),
    }
}

/// The access lists of `zone`, their keys from `keys`.
fn access(zone: &ZoneFile, keys: &Keys) -> anyhow::Result<ZoneAccess> {
    let lists = [
        (Action::Transfer, "transfer", &zone.transfer),
        (Action::Notify, "notify", &zone.notify),
    ];
    let access =
        lists
            .into_iter()
            .try_fold(ZoneAccess::default(), |access, (action, setting, list)| {
                let lines = list
                    .iter()
                    .map(|grant| (&grant.networks, grant.key.as_ref()));
                let grants = grants(setting, lines, keys)?;
                Ok::<_, anyhow::Error>(access.with(action, grants))
            })?;
    let lines = zone
        .update
        .iter()
        .map(|line| (&line.networks, line.key.as_ref()));
    let grants = grants("update", lines, keys)?;
    let limited = zone.update.iter().zip(grants).map(|(line, grant)| {
        let scope = scope(&zone.name.0, line).context("`update`")?;
        ensure!(
            line.key.is_some(),
            "`update`: a line has no `key`: an UPDATE is signed (D216)"
        );
        Ok(grant.within(scope))
    });
    Ok(access.with(Action::Update, limited.collect::<anyhow::Result<Vec<_>>>()?))
}

/// The lines of the list `setting`, each its networks and the name of its key, as grants: the key from `keys`.
fn grants<'l>(
    setting: &str,
    lines: impl Iterator<Item = (&'l Vec<Network>, Option<&'l Domain>)> + Clone,
    keys: &Keys,
) -> anyhow::Result<Vec<Grant>> {
    let networks: usize = lines.clone().map(|(networks, _)| networks.len()).sum();
    ensure!(
        networks <= MAX_LIST_NETWORKS,
        "`{setting}` lists {networks} networks, over {MAX_LIST_NETWORKS}"
    );
    lines
        .map(|(networks, key)| {
            ensure!(!networks.is_empty(), "`{setting}`: a line has no network");
            let key = match key {
                None => None,
                Some(name) => Some(self::key(keys, name, setting)?),
            };
            Ok(Grant::new(networks.iter().copied(), key))
        })
        .collect()
}

/// What the line `line` of the `update` list of the zone `apex` lets its clients change.
fn scope(apex: &Name<'static>, line: &UpdateFile) -> anyhow::Result<Scope> {
    let types = line.types.iter().map(|text| {
        (text.parse::<RecordType>()).map_err(|_| anyhow!("`types`: `{text}` is not a record type"))
    });
    let owner = match (line.owner, line.owner_names.is_empty()) {
        (None, true) => {
            ensure!(line.owner_match.is_none(), "`owner_match` needs an `owner`");
            None
        }
        (None, false) => bail!("`owner_names` needs `owner: name`"),
        (Some(OwnerFile::Key), true) => Some(Owner::Key),
        (Some(OwnerFile::Zone), true) => Some(Owner::Zone),
        (Some(OwnerFile::Name), false) => Some(Owner::Names(
            (line.owner_names.iter())
                .map(|text| owner_name(apex, text))
                .collect::<anyhow::Result<_>>()?,
        )),
        (Some(OwnerFile::Name), true) => bail!("`owner: name` needs `owner_names`"),
        (Some(_), false) => bail!("`owner_names` is for `owner: name`"),
    };
    let how = match line.owner_match.unwrap_or(MatchFile::SubOrEqual) {
        MatchFile::SubOrEqual => OwnerMatch::SubOrEqual,
        MatchFile::Equal => OwnerMatch::Equal,
        MatchFile::Sub => OwnerMatch::Sub,
        MatchFile::Pattern => OwnerMatch::Pattern,
    };
    Ok(Scope::new(
        owner.map(|owner| (owner, how)),
        types.collect::<anyhow::Result<Vec<_>>>()?,
    ))
}

/// The name `text` of `owner_names`: absolute with a trailing dot, else below the zone's apex as Knot reads it.
fn owner_name(apex: &Name<'static>, text: &str) -> anyhow::Result<Name<'static>> {
    let absolute = if text.ends_with('.') {
        text.to_owned()
    } else if apex.is_root() {
        format!("{text}.")
    } else {
        format!("{text}.{apex}")
    };
    absolute
        .parse()
        .map_err(|error| anyhow!("`owner_names`: `{text}` is not a name: {error}"))
}

/// Warns of each zone served below another that has no NS at its apex: the parent denies the child's apex, and
/// the names below, to a client that asks it for them, as NXDOMAIN, which RFC 8020 resolvers cache for the whole
/// subtree. Knot answers so; NSD answers NODATA from its shared tree (D208).
fn warn_undelegated(stage: &Authoritative) {
    for zone in stage.zones() {
        let Some(parent) = (zone.apex().parent()).and_then(|parent| stage.zone(&parent)) else {
            continue;
        };
        let question = Question::new(zone.apex().clone(), RecordType::NS);
        if !matches!(parent.answer(&question).end, End::Referral { .. }) {
            tracing::warn!(
                zone = %zone.apex(),
                parent = %parent.apex(),
                "zone served below a zone with no NS at its apex: the parent does not delegate it"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use dedens_proto::{Message, Opcode, Record, Update};
    use dedens_server::{Authority, Pipeline, VerifiedKey};
    use dedens_tsig::Keyring;

    use super::super::tests::env;
    use super::super::unix_seconds;
    use super::*;

    /// A configuration of an authoritative stage alone, serving `zones`, each a name and a file.
    fn serving(zones: &[(&str, &Path)]) -> String {
        let mut text = String::from(
            "listen: ['127.0.0.1:53']\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n",
        );
        for (name, file) in zones {
            writeln!(text, "      - {{name: {name}, file: {}}}", file.display()).unwrap();
        }
        text
    }

    fn read(text: &str, store: &mut Store) -> anyhow::Result<Pipeline> {
        crate::config::read(text, env, (&Pipeline::default(), None), store)
            .map(|config| config.pipeline)
    }

    /// The zone of RFC 4035 Appendix A, copied to `dir`.
    fn example(dir: &Path) -> PathBuf {
        let path = dir.join("example.zone");
        fs::copy(dedens_testkit::path("zones/rfc4035_appendix_a.zone"), &path).unwrap();
        path
    }

    #[test]
    fn the_zones_listed_are_served() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let pipeline = read(&serving(&[("example", &path)]), &mut Store::default()).unwrap();
        let [Stage::Authoritative(stage)] = pipeline.stages() else {
            panic!("{:?}", pipeline.stages());
        };
        let apexes: Vec<_> = stage
            .zones()
            .iter()
            .map(|zone| zone.apex().to_string())
            .collect();
        assert_eq!(apexes, ["example."]);
    }

    #[test]
    fn mistakes_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let error = |text: &str| format!("{:#}", read(text, &mut Store::default()).unwrap_err());
        let empty = serving(&[]).replace("    zones:\n", "    zones: []\n");
        assert!(
            error(&empty).contains("`zones` is empty"),
            "{}",
            error(&empty)
        );
        let twice = serving(&[("example", &path), ("EXAMPLE.", &path)]);
        assert!(
            error(&twice).contains("zone `example.` is given twice"),
            "{}",
            error(&twice)
        );
        let missing = serving(&[("example", &dir.path().join("missing.zone"))]);
        assert!(
            error(&missing).contains("stage `zones`, zone `example.`"),
            "{}",
            error(&missing)
        );
        // The SOA of the file is at `example.`: the zone of another name has none.
        let other = serving(&[("example.org", &path)]);
        assert!(
            error(&other).contains("zone `example.org.`"),
            "{}",
            error(&other)
        );
        let bad = serving(&[("exa..mple", &path)]);
        assert!(error(&bad).contains("is not a name"), "{}", error(&bad));
        let unknown = serving(&[("example", &path)]).replace(
            "    zones:\n",
            "    zones:\n      - {name: x, file: x.zone, ttl: 1}\n",
        );
        assert!(
            error(&unknown).contains("unknown field `ttl`"),
            "{}",
            error(&unknown)
        );
    }

    #[test]
    fn at_most_max_zones() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let names: Vec<String> = (0..=MAX_ZONES).map(|n| format!("z{n}.example")).collect();
        let zones: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), path.as_path()))
            .collect();
        let error = format!(
            "{:#}",
            read(&serving(&zones), &mut Store::default()).unwrap_err()
        );
        assert!(error.contains(&format!("over {MAX_ZONES}")), "{error}");
    }

    /// A secondary zone names its primaries, port 53 unless given, and their keys (D215); one never transferred is
    /// held all the same, answered SERVFAIL.
    #[test]
    fn secondary_zones_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.key");
        private(&secret, dedens_testkit::authoritative::TSIG_KEY.secret);
        let text = |primaries: &str| {
            format!(
                "keys:\n  - {{name: k, algorithm: hmac-sha256, secret_file: {}}}\nlisten: ['127.0.0.1:53']\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n      - {{name: example, {primaries}}}\n",
                secret.display()
            )
        };
        let read = |text: &str| {
            crate::config::read(
                text,
                env,
                (&Pipeline::default(), None),
                &mut Store::default(),
            )
        };
        let both = "secondary: {primaries: [{address: '192.0.2.53'}, {address: '[2001:db8::53]:5353', key: k}]}";
        let config = read(&text(both)).unwrap();
        let [secondary] = &config.peers.secondaries[..] else {
            panic!("{:?}", config.peers.secondaries);
        };
        assert_eq!(secondary.apex.to_string(), "example.");
        let primaries: Vec<_> = (secondary.primaries.iter())
            .map(|primary| {
                (
                    primary.address.to_string(),
                    primary.key.as_ref().map(|key| key.name().to_string()),
                )
            })
            .collect();
        assert_eq!(
            primaries,
            [
                ("192.0.2.53:53".to_owned(), None),
                ("[2001:db8::53]:5353".to_owned(), Some("k.".to_owned()))
            ]
        );
        assert_eq!(config.zones, ["example."]);
        // Without a version the zone keeps its lists: a NOTIFY for it finds its `notify` line.
        let notified = format!("{both}, notify: [{{networks: ['192.0.2.0/24']}}]");
        let config = read(&text(&notified)).unwrap();
        let [Stage::Authoritative(stage)] = config.pipeline.stages() else {
            panic!("{:?}", config.pipeline.stages());
        };
        let Some(Authority::Unavailable(access)) = stage.access(&"www.example.".parse().unwrap())
        else {
            panic!("without a version");
        };
        let from = |address: &str| address.parse().unwrap();
        assert!(access.permits(Action::Notify, from("192.0.2.7"), None));
        assert!(!access.permits(Action::Notify, from("198.51.100.7"), None));

        let error = |primaries: &str| format!("{:#}", read(&text(primaries)).unwrap_err());
        let cases = [
            (
                "file: x.zone, secondary: {primaries: [{address: '192.0.2.53'}]}",
                "give one of `file`, `secondary` and `kubernetes`",
            ),
            (
                "secondary: {primaries: [{address: '192.0.2.53'}]}, update: [{networks: ['192.0.2.0/24']}]",
                "stage `zones`, zone `example.`: a secondary zone takes no `update`",
            ),
            (
                "transfer: []",
                "give one of `file`, `secondary` and `kubernetes`",
            ),
            ("secondary: {primaries: []}", "`primaries` is empty"),
            (
                "secondary: {primaries: [{address: primary.example}]}",
                "is not an IP address",
            ),
            (
                "secondary: {primaries: [{address: '192.0.2.53:0'}]}",
                "is port 0 or the unspecified address",
            ),
            (
                "secondary: {primaries: [{address: '0.0.0.0'}]}",
                "is port 0 or the unspecified address",
            ),
            (
                "secondary: {primaries: [{address: '[::]:53'}]}",
                "is port 0 or the unspecified address",
            ),
            (
                "secondary: {primaries: [{address: '192.0.2.53', key: other}]}",
                "key `other.` is not in `keys`",
            ),
        ];
        for (primaries, expected) in cases {
            assert!(
                error(primaries).contains(expected),
                "{primaries}: {}",
                error(primaries)
            );
        }
        let many = vec!["{address: '192.0.2.53'}"; MAX_PRIMARIES + 1].join(", ");
        let many = error(&format!("secondary: {{primaries: [{many}]}}"));
        assert!(many.contains(&format!("over {MAX_PRIMARIES}")), "{many}");
    }

    /// A configuration connected to Kubernetes, of an authoritative stage of `zones`.
    fn kubernetes_text(zones: &str) -> String {
        format!(
            "kubernetes: {{}}\nlisten: ['127.0.0.1:53']\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n{zones}"
        )
    }

    /// `text` read, its files none.
    fn read_text(text: &str) -> anyhow::Result<crate::config::Config> {
        crate::config::read(
            text,
            env,
            (&Pipeline::default(), None),
            &mut Store::default(),
        )
    }

    /// D227: a `kubernetes` zone and its reverse zones make the cluster domain, held without a version until the
    /// source builds one.
    #[test]
    fn kubernetes_zones_are_read() {
        let written = "      - {name: cluster.local, kubernetes: {ttl: 5, namespaces: [default], labels: {app: web}, ns_service: {namespace: kube-system, name: kube-dns}, pods: disabled, startup_timeout_ms: 0, bounds: {services: 10}}, transfer: [{networks: ['192.0.2.0/24']}]}\n      - {name: 96.10.in-addr.arpa, kubernetes: {reverse_of: cluster.local}}\n";
        let config = read_text(&kubernetes_text(written)).unwrap();
        let zone: Name<'static> = "cluster.local".parse().unwrap();
        let mut settings = dedens_kubernetes::Settings::new(zone.clone());
        settings.reverse = vec!["96.10.in-addr.arpa".parse().unwrap()];
        settings.ttl = dedens_kubernetes::ZoneTtl::new(5).unwrap();
        settings.namespaces =
            dedens_kubernetes::Namespaces::Listed(["default".parse().unwrap()].into());
        settings.labels = dedens_kubernetes::Selector::new([("app", "web")]).unwrap();
        settings.ns_service = Some(dedens_kubernetes::ServiceKey {
            namespace: "kube-system".parse().unwrap(),
            name: "kube-dns".parse().unwrap(),
        });
        settings.bounds.services = 10;
        let expected = crate::kubernetes::ClusterDomain {
            settings,
            pods: dedens_server::Pods::Disabled,
            startup_timeout: None,
            history: [zone].into(),
        };
        assert_eq!(config.peers.cluster, Some(expected));
        assert_eq!(config.zones, ["96.10.in-addr.arpa.", "cluster.local."]);
        let [Stage::Authoritative(stage)] = config.pipeline.stages() else {
            panic!("{:?}", config.pipeline.stages());
        };
        let Some(Authority::Unavailable(access)) =
            stage.access(&"www.cluster.local.".parse().unwrap())
        else {
            panic!("without a version");
        };
        let from = "192.0.2.7".parse().unwrap();
        assert!(access.permits(Action::Transfer, from, None));
        // The defaults: every namespace, pods answered, 5 s for the lists.
        let config = read_text(&kubernetes_text(
            "      - {name: cluster.local, kubernetes: {}}\n",
        ))
        .unwrap();
        let Some(cluster) = config.peers.cluster else {
            panic!("no cluster domain");
        };
        assert_eq!(
            cluster.settings,
            dedens_kubernetes::Settings::new("cluster.local".parse().unwrap())
        );
        assert_eq!(cluster.pods, dedens_server::Pods::Insecure);
        assert_eq!(
            cluster.startup_timeout,
            Some(std::time::Duration::from_secs(5))
        );
        assert!(cluster.history.is_empty());
    }

    /// D227: the settings of a `kubernetes` zone and of its reverse zones are checked.
    #[test]
    fn kubernetes_zones_are_checked() {
        let error = |zones: &str| format!("{:#}", read_text(&kubernetes_text(zones)).unwrap_err());
        let cluster = |settings: &str| {
            format!("      - {{name: cluster.local, kubernetes: {{{settings}}}}}\n")
        };
        let reverse = |apex: &str, settings: &str| {
            format!("      - {{name: {apex}, kubernetes: {{{settings}}}}}\n")
        };
        let cases = [
            (cluster("ttl: 3601"), "`ttl`: 3601 is over 3600 s"),
            (
                cluster("namespaces: [default], namespace_labels: {team: dns}"),
                "give one of `namespaces` and `namespace_labels`",
            ),
            (cluster("namespaces: []"), "`namespaces` is empty"),
            (cluster("namespaces: [Default]"), "`namespaces`: `Default`"),
            (cluster("namespace_labels: {'-': x}"), "`namespace_labels`"),
            (cluster("labels: {'-': x}"), "`labels`"),
            (
                cluster("ns_service: {namespace: kube-system, name: Kube}"),
                "`ns_service`: `Kube`",
            ),
            (
                cluster("bounds: {services: 0}"),
                "`bounds`: `services` is 0, out of 1 to",
            ),
            (
                cluster("bounds: {records: 100000000}"),
                "`bounds`: `records` is 100000000, out of 1 to",
            ),
            (
                cluster("startup_timeout_ms: 300001"),
                "`startup_timeout_ms`: 300001 is over 300000",
            ),
            (cluster("pods: verified"), "unknown variant `verified`"),
            (cluster("debounce: {}"), "unknown field `debounce`"),
            (
                format!("{}{}", cluster(""), reverse("10.in-addr.arpa", "reverse_of: cluster.local, ttl: 5")),
                "zone `10.in-addr.arpa.`: `kubernetes`: a reverse zone takes only `reverse_of`",
            ),
            (
                format!("{}{}", cluster(""), reverse("10.in-addr.arpa", "reverse_of: other.local")),
                "`reverse_of: other.local.` is no `kubernetes` zone of the stage",
            ),
            (
                reverse("10.in-addr.arpa", "reverse_of: cluster.local"),
                "`reverse_of: cluster.local.` is no `kubernetes` zone of the stage",
            ),
            (
                format!("{}{}", cluster(""), reverse("example", "reverse_of: cluster.local")),
                "reverse zone example. is under neither in-addr.arpa nor ip6.arpa",
            ),
            (
                format!("{}{}", cluster(""), reverse("other.local", "")),
                "two cluster domains, `cluster.local.` and `other.local.`",
            ),
            (
                "      - {name: cluster.local, kubernetes: {}, update: [{networks: ['192.0.2.0/24']}]}\n"
                    .to_owned(),
                "zone `cluster.local.`: a `kubernetes` zone takes no `update`",
            ),
            (
                "      - {name: cluster.local, kubernetes: {}, file: x.zone}\n".to_owned(),
                "give one of `file`, `secondary` and `kubernetes`",
            ),
        ];
        for (zones, expected) in cases {
            assert!(
                error(&zones).contains(expected),
                "{zones}: {}",
                error(&zones)
            );
        }
        let unconnected = kubernetes_text(&cluster("")).replace("kubernetes: {}\nlisten", "listen");
        let unconnected = format!("{:#}", read_text(&unconnected).unwrap_err());
        assert!(
            unconnected.contains("the `kubernetes` section says where the API server is"),
            "{unconnected}"
        );
    }

    /// D217: a zone's `notify_to` targets are read with their keys, its version notified to them; a zone without
    /// `notify_to`, or a secondary zone without a version, notifies no one.
    #[test]
    fn notify_targets_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let keys = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let read = |lists: &str| {
            let text = guarded(dir.path(), &path, keys, lists);
            crate::config::read(
                &text,
                env,
                (&Pipeline::default(), None),
                &mut Store::default(),
            )
        };
        let lists = "        notify_to: [{address: '192.0.2.53'}, {address: '[2001:db8::53]:5353', key: k}]\n";
        let config = read(lists).unwrap();
        let [notification] = &config.peers.notifications[..] else {
            panic!("{:?}", config.peers.notifications);
        };
        assert_eq!(notification.apex().to_string(), "example.");
        assert_eq!(notification.serial, 1_081_539_377);
        let targets: Vec<_> = (notification.targets.iter())
            .map(|target| {
                let key = target.key.as_ref().map(|key| key.name().to_string());
                (target.address.to_string(), key)
            })
            .collect();
        assert_eq!(
            targets,
            [
                ("192.0.2.53:53".to_owned(), None),
                ("[2001:db8::53]:5353".to_owned(), Some("k.".to_owned()))
            ]
        );
        assert!(read("").unwrap().peers.notifications.is_empty());
        let secondary = "\n      - {name: example.net, secondary: {primaries: [{address: '192.0.2.53'}]}, notify_to: [{address: '192.0.2.54'}]}\n";
        let config = read(secondary).unwrap();
        assert!(
            config.peers.notifications.is_empty(),
            "{:?}",
            config.peers.notifications
        );

        let error = |lists: &str| format!("{:#}", read(lists).unwrap_err());
        let unknown = error("        notify_to: [{address: '192.0.2.53', key: other}]\n");
        assert!(
            unknown.contains("key `other.` is not in `keys`"),
            "{unknown}"
        );
        let many = vec!["{address: '192.0.2.53'}"; MAX_NOTIFY_TARGETS + 1].join(", ");
        let many = error(&format!("        notify_to: [{many}]\n"));
        assert!(
            many.contains(&format!("over {MAX_NOTIFY_TARGETS}")),
            "{many}"
        );
    }

    /// [`serving`] `example` from `path` with `keys` and the zone's access lists `lists`, a key file of the captures'
    /// secret (D203) written to `dir` as `secret.key`, once: a file written again is a file changed (D211).
    fn guarded(dir: &Path, path: &Path, keys: &str, lists: &str) -> String {
        let secret = dir.join("secret.key");
        if !secret.exists() {
            private(&secret, dedens_testkit::authoritative::TSIG_KEY.secret);
        }
        let keys = keys.replace("SECRET", &secret.display().to_string());
        format!(
            "{keys}listen: ['127.0.0.1:53']\npipeline: [zones]\nstages:\n  zones:\n    type: authoritative\n    zones:\n      - name: example\n        file: {}\n{lists}",
            path.display()
        )
    }

    /// Writes `text` to `path`, readable by its owner alone (D115).
    fn private(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The key of the captures (D203) named `name`, of `algorithm`.
    fn key(name: &str, algorithm: &str) -> dedens_tsig::Key {
        let secret = dedens_testkit::authoritative::TSIG_KEY.secret;
        dedens_tsig::Key::from_base64(name.parse().unwrap(), algorithm.parse().unwrap(), secret)
            .unwrap()
    }

    /// The key `name` of `pipeline`, of a request signed with it now and verified: the one way to get a
    /// `VerifiedKey`.
    fn verified<'p>(pipeline: &'p Pipeline, name: &str) -> VerifiedKey<'p> {
        let query = Message::query(7, Question::new(name.parse().unwrap(), RecordType::SOA));
        let mut request = query.to_vec().unwrap();
        let key = key(name, "hmac-sha256");
        dedens_tsig::sign_request(&key, &mut request, unix_seconds()).unwrap();
        pipeline.verified_key(&request).unwrap()
    }

    /// D211: the keys are read from their files, the access lists of a zone built with them, a line of a key
    /// permitting requests signed with it alone, a line without one unsigned requests alone.
    #[test]
    fn keys_and_access_lists_are_built() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let keys = "keys:\n  - {name: Secondary, algorithm: HMAC-SHA256, secret_file: SECRET}\n";
        let lists = "        transfer:\n          - {networks: ['192.0.2.0/24'], key: secondary.}\n        notify:\n          - {networks: ['2001:db8::/32']}\n";
        let pipeline = read(
            &guarded(dir.path(), &path, keys, lists),
            &mut Store::default(),
        )
        .unwrap();
        assert_eq!(pipeline.keys().map(Keyring::len), Some(1));
        let [Stage::Authoritative(stage)] = pipeline.stages() else {
            panic!("{:?}", pipeline.stages());
        };
        let Some(Authority::Zone(_, access)) = stage.access(&"www.example.".parse().unwrap())
        else {
            panic!("in the zone");
        };
        let other = Pipeline::default().with_keys(
            Keyring::new([key("other", "hmac-sha256")]).unwrap(),
            Arc::new(unix_seconds),
        );
        let secondary = verified(&pipeline, "secondary");
        let inside = "192.0.2.7".parse().unwrap();
        assert!(access.permits(Action::Transfer, inside, Some(secondary)));
        assert!(!access.permits(Action::Transfer, inside, None));
        assert!(!access.permits(Action::Transfer, inside, Some(verified(&other, "other"))));
        assert!(!access.permits(
            Action::Transfer,
            "198.51.100.1".parse().unwrap(),
            Some(secondary)
        ));
        let primary = "2001:db8::53".parse().unwrap();
        assert!(access.permits(Action::Notify, primary, None));
        assert!(!access.permits(Action::Notify, primary, Some(secondary)));
        assert!(!access.permits(Action::Update, primary, None));
    }

    /// D216: a zone with an `update` list keeps its versions in `state_dir/zones`, the directory the user root
    /// drops to must write, as for a secondary (D215); without one, it need not.
    #[test]
    fn a_zone_updated_is_kept_in_the_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let keys = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let prepared = |lists: &str| {
            let text = format!(
                "state_dir: /state\n{}",
                guarded(dir.path(), &path, keys, lists)
            );
            let config = crate::config::read(
                &text,
                env,
                (&Pipeline::default(), None),
                &mut Store::default(),
            );
            let config = config.unwrap();
            let zones = crate::secondary::dir(&config.downloads.state_dir);
            let (written, _) = crate::dirs(&config.downloads, &zones, crate::kept(&config));
            (config.updating, written.len())
        };
        let update = "        update:\n          - {networks: ['192.0.2.0/24'], key: k}\n";
        assert_eq!(prepared(update), (true, 1));
        assert_eq!(prepared(""), (false, 0));
    }

    /// D216: a line of the `update` list limits the names and the types its key may change, as Knot's
    /// `update-owner` and `update-type` do; the names written without a final dot are below the zone.
    #[test]
    fn an_update_line_limits_the_names_and_the_types() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let keys = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let lists = "        update:\n          - {networks: ['192.0.2.0/24'], key: k, types: [TXT, a], owner: name, owner_match: pattern, owner_names: ['*.dyn', 'fixed.example.']}\n";
        let pipeline = read(
            &guarded(dir.path(), &path, keys, lists),
            &mut Store::default(),
        )
        .unwrap();
        let [Stage::Authoritative(stage)] = pipeline.stages() else {
            panic!("{:?}", pipeline.stages());
        };
        let Some(Authority::Zone(_, access)) = stage.access(&"www.example.".parse().unwrap())
        else {
            panic!("in the zone");
        };
        let from = "192.0.2.7".parse().unwrap();
        let key = verified(&pipeline, "k");
        // The change of type `rtype` of the RRset at `owner` deleted (RFC 2136 §2.5.2: class ANY, no data).
        let permitted = |owner: &str, rtype: u8| {
            let wire = [0, 0, rtype, 0, 255, 0, 0, 0, 0, 0, 0];
            let (read, _) = Record::from_wire(&wire).unwrap();
            let record = Record {
                name: owner.parse().unwrap(),
                ..read.record.into_owned()
            };
            let mut message = Message::query(
                1,
                Question::new("example.".parse().unwrap(), RecordType::SOA),
            );
            message.header.opcode = Opcode::UPDATE;
            message.authority = vec![record];
            let update = Update::read(message).unwrap();
            access.permits_update(from, Some(key), &update)
        };
        assert!(permitted("a.dyn.example.", 16), "TXT");
        assert!(
            permitted("B.DYN.example.", 1),
            "A: the case of a name is free"
        );
        assert!(!permitted("a.dyn.example.", 28), "AAAA is not listed");
        assert!(
            !permitted("a.b.dyn.example.", 1),
            "a pattern has as many labels as the name"
        );
        assert!(
            permitted("fixed.example.", 1),
            "`fixed.example.` is absolute"
        );
        assert!(!permitted("fixed.example.example.", 1));
    }

    /// D211: the access lists and the keys refuse what they cannot honour.
    #[test]
    fn access_list_and_key_mistakes_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let key = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let error = |keys: &str, lists: &str| {
            let text = guarded(dir.path(), &path, keys, lists);
            format!("{:#}", read(&text, &mut Store::default()).unwrap_err())
        };
        let cases = [
            (
                key,
                "        transfer:\n          - {networks: ['192.0.2.0/24'], key: j}\n",
                "key `j.` is not in `keys`",
            ),
            (
                key,
                "        update:\n          - {networks: []}\n",
                "`update`: a line has no network",
            ),
            (
                key,
                "        update:\n          - {networks: ['192.0.2.0/24']}\n",
                "`update`: a line has no `key`",
            ),
            (
                key,
                "        notify:\n          - {networks: ['192.0.2.1/24']}\n",
                "bits set past",
            ),
            (
                key,
                "        notify:\n          - {network: ['192.0.2.0/24']}\n",
                "unknown field `network`",
            ),
            (
                "keys:\n  - {name: k, algorithm: hmac-md5, secret_file: SECRET}\n",
                "",
                "unknown TSIG algorithm",
            ),
            (
                "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n  - {name: K., algorithm: hmac-sha1, secret_file: SECRET}\n",
                "",
                "two TSIG keys are named K.",
            ),
            (
                "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: /nonexistent/k.key}\n",
                "",
                "cannot read the key",
            ),
        ];
        for (keys, lists, expected) in cases {
            let error = error(keys, lists);
            assert!(error.contains(expected), "{expected}: {error}");
        }
        // Not base64, without echoing the secret.
        let secret = dir.path().join("garbled.key");
        private(&secret, "not*base64*secret");
        let garbled = format!(
            "keys:\n  - {{name: k, algorithm: hmac-sha256, secret_file: {}}}\n",
            secret.display()
        );
        let refused = error(&garbled, "");
        assert!(refused.contains("holds no secret in base64"), "{refused}");
        assert!(!refused.contains("not*base64"), "{refused}");
        // Longer than the most a file holds.
        private(&secret, &"A".repeat(1025));
        let long = error(&garbled, "");
        assert!(long.contains("is longer than 1024 bytes"), "{long}");
        // Keys where no zone signs.
        let text = format!(
            "{key}{}",
            serving(&[]).replace("type: authoritative\n    zones:\n", "type: cache\n")
        );
        let text = text.replace(
            "SECRET",
            &dir.path().join("secret.key").display().to_string(),
        );
        let error = format!("{:#}", read(&text, &mut Store::default()).unwrap_err());
        assert!(
            error.contains("`keys` needs an authoritative stage"),
            "{error}"
        );
    }

    /// D216: the limits of an `update` line that contradict one another, or name nothing, are errors.
    #[test]
    fn the_limits_of_an_update_line_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let key = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let cases = [
            ("types: [TXTT]", "`TXTT` is not a record type"),
            ("owner_match: equal", "`owner_match` needs an `owner`"),
            (
                "owner: zone, owner_names: [a]",
                "`owner_names` is for `owner: name`",
            ),
            ("owner_names: [a]", "`owner_names` needs `owner: name`"),
            ("owner: name", "`owner: name` needs `owner_names`"),
        ];
        for (limits, expected) in cases {
            let line = format!(
                "        update:\n          - {{networks: ['192.0.2.0/24'], key: k, {limits}}}\n"
            );
            let text = guarded(dir.path(), &path, key, &line);
            let error = format!("{:#}", read(&text, &mut Store::default()).unwrap_err());
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    /// D211, D115: at most [`MAX_LIST_NETWORKS`] networks a list, [`super::super::tsig::MAX_KEYS`] keys.
    #[test]
    fn at_most_max_list_networks_and_max_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let networks: Vec<String> = (0..=MAX_LIST_NETWORKS)
            .map(|n| format!("'10.{}.{}.0/24'", n / 256, n % 256))
            .collect();
        let lists = format!(
            "        transfer:\n          - {{networks: [{}]}}\n",
            networks.join(", ")
        );
        let text = guarded(dir.path(), &path, "", &lists);
        let error = format!("{:#}", read(&text, &mut Store::default()).unwrap_err());
        assert!(
            error.contains(&format!("over {MAX_LIST_NETWORKS}")),
            "{error}"
        );
        // The bound itself is accepted.
        let lists = lists.replacen("'10.0.0.0/24', ", "", 1);
        read(
            &guarded(dir.path(), &path, "", &lists),
            &mut Store::default(),
        )
        .unwrap();

        let most = super::super::tsig::MAX_KEYS;
        let mut keys = String::from("keys:\n");
        for n in 0..=most {
            writeln!(
                keys,
                "  - {{name: k{n}, algorithm: hmac-sha256, secret_file: SECRET}}"
            )
            .unwrap();
        }
        let error = format!(
            "{:#}",
            read(
                &guarded(dir.path(), &path, &keys, ""),
                &mut Store::default()
            )
            .unwrap_err()
        );
        assert!(error.contains(&format!("over {most}")), "{error}");
    }

    /// D211, D122: the key files are read at start only; a reload, or the build after the privileges are dropped,
    /// keeps the keys read then while their files are as they were, and revokes them when a file cannot be stat.
    #[test]
    fn the_keys_read_at_start_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let keys = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let lists = "        transfer:\n          - {networks: ['192.0.2.0/24'], key: k}\n";
        let text = guarded(dir.path(), &path, keys, lists);
        let mut store = Store::default();
        let started = read(&text, &mut store).unwrap();
        let reloaded = crate::config::read(&text, env, (&started, Some(1)), &mut store)
            .unwrap()
            .pipeline;
        let k = reloaded
            .keys()
            .and_then(|keys| keys.get(&"k.".parse().unwrap()));
        assert_eq!(
            k.map(dedens_tsig::Key::algorithm),
            Some(dedens_tsig::Algorithm::HmacSha256)
        );
        // A key added on reload is not read: the line naming it is an error.
        let keys =
            format!("{keys}  - {{name: j, algorithm: hmac-sha256, secret_file: /nonexistent}}\n");
        let added = guarded(
            dir.path(),
            &path,
            &keys,
            &lists.replace("key: k}", "key: j}"),
        );
        let error = crate::config::read(&added, env, (&started, Some(1)), &mut store).unwrap_err();
        assert!(
            format!("{error:#}")
                .contains("key `j.` is not read: a key added or changed takes a restart"),
            "{error:#}"
        );
        // The file gone, so that it cannot be stat: the key is revoked, the fail-safe; a line naming it is refused.
        fs::remove_file(dir.path().join("secret.key")).unwrap();
        let error = crate::config::read(&text, env, (&started, Some(1)), &mut store).unwrap_err();
        assert!(
            format!("{error:#}").contains("key `k.` is not read"),
            "{error:#}"
        );
    }

    /// D211: a reload keeps the keys of the file that it still names, with their algorithm and secret file, and
    /// revokes the others; a line naming a key revoked is an error, as one naming a key added.
    #[test]
    fn a_reload_revokes_the_keys_it_drops() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let both = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n  - {name: j, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let granting = |key: &str| {
            format!("        transfer:\n          - {{networks: ['192.0.2.0/24'], key: {key}}}\n")
        };
        let mut store = Store::default();
        let text = guarded(dir.path(), &path, both, &granting("k"));
        // `other.key` is the same file as `secret.key`, so that only its path tells it from the one read.
        fs::hard_link(dir.path().join("secret.key"), dir.path().join("other.key")).unwrap();
        let started = read(&text, &mut store).unwrap();
        assert_eq!(started.keys().map(Keyring::len), Some(2));
        let reload = |text: &str, store: &mut Store| {
            crate::config::read(text, env, (&started, Some(1)), store).map(|config| config.pipeline)
        };
        let names = |pipeline: &Pipeline| {
            let keys = pipeline.keys().unwrap();
            ["k.", "j."].map(|name| keys.get(&name.parse().unwrap()).is_some())
        };
        // The same keys, in another order and case: all kept.
        let same = "keys:\n  - {name: J, algorithm: HMAC-SHA256, secret_file: SECRET}\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let text = guarded(dir.path(), &path, same, &granting("k"));
        assert_eq!(names(&reload(&text, &mut store).unwrap()), [true, true]);
        // Without `k`: revoked, `j` kept; a line naming `k` is refused.
        let only_j = "keys:\n  - {name: j, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let text = guarded(dir.path(), &path, only_j, &granting("j"));
        assert_eq!(names(&reload(&text, &mut store).unwrap()), [false, true]);
        let text = guarded(dir.path(), &path, only_j, &granting("k"));
        let error = reload(&text, &mut store).unwrap_err();
        assert!(
            format!("{error:#}").contains("key `k.` is not in `keys`"),
            "{error:#}"
        );
        // Another algorithm, or another secret file: changed, so not read, and dropped.
        let sha512 = only_j.replace("hmac-sha256", "hmac-sha512");
        let text = guarded(dir.path(), &path, &sha512, "");
        assert_eq!(names(&reload(&text, &mut store).unwrap()), [false, false]);
        let moved = only_j.replace(
            "SECRET",
            &dir.path().join("other.key").display().to_string(),
        );
        let text = guarded(dir.path(), &path, &moved, "");
        assert_eq!(names(&reload(&text, &mut store).unwrap()), [false, false]);
        // The secret file rewritten in place, the same path: changed, so not read, and dropped.
        let text = guarded(dir.path(), &path, same, "");
        assert_eq!(names(&reload(&text, &mut store).unwrap()), [true, true]);
        private(
            &dir.path().join("secret.key"),
            "b3RoZXIgc2VjcmV0IG9mIHRoaXJ0eS10d28gYnl0ZXM=",
        );
        assert_eq!(names(&reload(&text, &mut store).unwrap()), [false, false]);
        // No `keys` at all: every key revoked.
        let text = guarded(dir.path(), &path, "", "");
        assert_eq!(
            reload(&text, &mut store).unwrap().keys().map(Keyring::len),
            Some(0)
        );
    }

    /// D211: a reload that leaves the authoritative stage, and the `keys` with it, is a forwarder; `keys` left in
    /// the file without the stage are refused.
    #[test]
    fn a_reload_may_drop_the_authoritative_stage_and_the_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let keys = "keys:\n  - {name: k, algorithm: hmac-sha256, secret_file: SECRET}\n";
        let mut store = Store::default();
        let started = read(&guarded(dir.path(), &path, keys, ""), &mut store).unwrap();
        assert_eq!(started.keys().map(Keyring::len), Some(1));
        let forwarder = |keys: &str| {
            let text = format!(
                "{keys}listen: ['127.0.0.1:53']\npipeline: [cache]\nstages:\n  cache: {{type: cache}}\n"
            );
            let text = text.replace(
                "SECRET",
                &dir.path().join("secret.key").display().to_string(),
            );
            crate::config::read(&text, env, (&started, Some(1)), &mut Store::default())
        };
        assert!(forwarder("").unwrap().pipeline.keys().is_none());
        let error = forwarder(keys).map(|_| ()).unwrap_err();
        assert!(
            format!("{error:#}").contains("`keys` needs an authoritative stage"),
            "{error:#}"
        );
    }

    #[test]
    fn the_authoritative_stage_comes_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = example(dir.path());
        let text = serving(&[("example", &path)])
            .replace("pipeline: [zones]", "pipeline: [hosts, zones]")
            + "  hosts:\n    type: hosts\n    entries: ['192.0.2.1 a.test']\n";
        let error = format!("{:#}", read(&text, &mut Store::default()).unwrap_err());
        assert!(error.contains("stage `zones` comes after"), "{error}");
    }
}
