//! Zone access lists (D211): who may transfer a zone (RFC 5936 §5, RFC 9103 §9.4), notify the server of its
//! changes (RFC 1996 §5) or update it (RFC 2136 §3.3), by network and TSIG key (RFC 8945). The handlers that ask
//! are steps of their own; a refusal is theirs to answer, REFUSED with EDE 18 (Prohibited, RFC 8914 §4.19).

use std::net::IpAddr;

use dedens_proto::{Change, Name, RecordType, Update};
use dedens_tsig::{Algorithm, Key};

use crate::access::Network;
use crate::pipeline::VerifiedKey;

/// What a client asks of a zone that the zone's access lists guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// AXFR or IXFR of the zone (RFC 5936 §5, RFC 1995).
    Transfer,
    /// NOTIFY of a change to the zone (RFC 1996 §5).
    Notify,
    /// UPDATE of the zone (RFC 2136 §3.3).
    Update,
}

/// A line of an access list: the clients in one of `networks` whose request is signed with `key`, or, without a
/// key, is unsigned. A signed request matches only a line naming its key, by name and algorithm: Knot's
/// `check_addr_key` (`src/knot/updates/acl.c`) and NSD's `acl_key_matches` (`nsd/options.c`) match so.
#[derive(Debug, Clone)]
pub struct Grant {
    networks: Box<[Network]>,
    key: Option<(Name<'static>, Algorithm)>,
    scope: Scope,
}

/// How the owner of a record stands to a name an `update` line limits it to: Knot's `update-owner-match`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OwnerMatch {
    /// The name or below it.
    #[default]
    SubOrEqual,
    /// The name itself.
    Equal,
    /// Below the name, not the name itself.
    Sub,
    /// The name with `*` labels, each standing for any one label: as many labels as the name has.
    Pattern,
}

/// The names an `update` line limits the records changed to: Knot's `update-owner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The name of the TSIG key that signed the request.
    Key,
    /// The zone's apex.
    Zone,
    /// Any of these names.
    Names(Box<[Name<'static>]>),
}

/// What an `update` line lets its clients change, beyond the zone: Knot's `update-owner` and `update-type`
/// (`update_match`, `src/knot/updates/acl.c`), which RFC 3007 §3.1 asks for (a SHOULD). Every record of the update
/// section must be within it: a deletion of a name, whose type is ANY, is within a list of types only if it names
/// ANY. The default limits nothing.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    owner: Option<(Owner, OwnerMatch)>,
    types: Box<[RecordType]>,
}

impl Scope {
    /// Records at `owner`, standing to the names as `how` says, and of one of `types`; none of either limits
    /// nothing. A list of `types` is of data types.
    #[must_use]
    pub fn new(
        owner: Option<(Owner, OwnerMatch)>,
        types: impl IntoIterator<Item = RecordType>,
    ) -> Self {
        Self {
            owner,
            types: types.into_iter().collect(),
        }
    }

    /// Whether every change of `update`, made by the client that signed with `key`, is within the scope.
    fn permits(&self, update: &Update<'_>, key: Option<&Key>) -> bool {
        update.changes().iter().all(|change| {
            let (name, rtype) = match change {
                Change::Add(record) => (&record.name, record.rtype()),
                Change::DeleteRrset(name, rtype) => (name, *rtype),
                Change::DeleteName(name) => (name, RecordType::ANY),
                Change::Delete(name, rdata) => (name, rdata.rtype()),
            };
            (self.types.is_empty() || self.types.contains(&rtype))
                && self.owns(name, update.zone(), key)
        })
    }

    fn owns(&self, name: &Name<'_>, zone: &Name<'_>, key: Option<&Key>) -> bool {
        let Some((owner, how)) = &self.owner else {
            return true;
        };
        match owner {
            Owner::Key => key.is_some_and(|key| stands(name, key.name(), *how)),
            Owner::Zone => stands(name, zone, *how),
            Owner::Names(names) => names.iter().any(|limit| stands(name, limit, *how)),
        }
    }
}

/// Whether `name` stands to `limit` as `how` says: Knot's `match_name` and `match_pattern` (`acl.c`).
fn stands(name: &Name<'_>, limit: &Name<'_>, how: OwnerMatch) -> bool {
    match how {
        OwnerMatch::SubOrEqual => name.is_within(limit),
        OwnerMatch::Equal => name == limit,
        OwnerMatch::Sub => name.is_within(limit) && name != limit,
        OwnerMatch::Pattern => {
            name.label_count() == limit.label_count()
                && name
                    .labels()
                    .zip(limit.labels())
                    .all(|(label, wanted)| wanted == b"*" || label.eq_ignore_ascii_case(wanted))
        }
    }
}

impl Grant {
    /// The clients in one of `networks`, their requests signed with `key`, or unsigned when `key` is `None`. No
    /// network matches no client.
    #[must_use]
    pub fn new(networks: impl IntoIterator<Item = Network>, key: Option<&Key>) -> Self {
        Self {
            networks: networks.into_iter().collect(),
            key: key.map(|key| (key.name().clone(), key.algorithm())),
            scope: Scope::default(),
        }
    }

    /// The same line, letting its clients change what `scope` says of a zone (an `update` line's).
    #[must_use]
    pub fn within(mut self, scope: Scope) -> Self {
        self.scope = scope;
        self
    }

    /// Whether the request from `from`, signed with `key` if any, is one of this line's.
    fn matches(&self, from: IpAddr, key: Option<&Key>) -> bool {
        let signer = key.map(|key| (key.name(), key.algorithm()));
        self.key
            .as_ref()
            .map(|(name, algorithm)| (name, *algorithm))
            == signer
            && self.networks.iter().any(|network| network.contains(from))
    }
}

/// The access lists of a zone, one per [`Action`]: a request is permitted when a [`Grant`] of the action's list
/// matches it. The lists are empty by default: nothing is permitted, as RFC 5936 §5 asks of transfers.
#[derive(Debug, Clone, Default)]
pub struct ZoneAccess {
    transfer: Box<[Grant]>,
    notify: Box<[Grant]>,
    update: Box<[Grant]>,
}

impl ZoneAccess {
    /// The same lists, but for `action`'s, which is `grants`.
    #[must_use]
    pub fn with(mut self, action: Action, grants: impl IntoIterator<Item = Grant>) -> Self {
        *self.list_mut(action) = grants.into_iter().collect();
        self
    }

    /// Whether the client at `from`, its request verified as signed with `key` or unsigned, may do `action` to
    /// the zone; for [`Action::Update`], whether it may make any update: its changes are asked of
    /// [`ZoneAccess::permits_update`].
    ///
    /// The key is a [`VerifiedKey`]: nothing but a verification makes one. An IPv4-mapped IPv6 address is
    /// the IPv4 one. The lists are searched in order, each network of each line: their length is bounded where they
    /// are written (D115).
    #[must_use]
    pub fn permits(&self, action: Action, from: IpAddr, key: Option<VerifiedKey<'_>>) -> bool {
        let key = key.map(VerifiedKey::key);
        self.list(action)
            .iter()
            .any(|grant| grant.matches(from, key))
    }

    /// Whether the client at `from`, signed with `key` or unsigned, may make `update`: a line of the `update` list
    /// matches it as [`ZoneAccess::permits`] says, and every change is within the line's [`Scope`]. A line is
    /// searched in order, as Knot's `acl_allowed` does; the first to match both permits.
    #[must_use]
    pub fn permits_update(
        &self,
        from: IpAddr,
        key: Option<VerifiedKey<'_>>,
        update: &Update<'_>,
    ) -> bool {
        let key = key.map(VerifiedKey::key);
        self.update
            .iter()
            .any(|grant| grant.matches(from, key) && grant.scope.permits(update, key))
    }

    fn list(&self, action: Action) -> &[Grant] {
        match action {
            Action::Transfer => &self.transfer,
            Action::Notify => &self.notify,
            Action::Update => &self.update,
        }
    }

    const fn list_mut(&mut self, action: Action) -> &mut Box<[Grant]> {
        match action {
            Action::Transfer => &mut self.transfer,
            Action::Notify => &mut self.notify,
            Action::Update => &mut self.update,
        }
    }
}

#[cfg(test)]
mod tests {
    use dedens_proto::rdata::RData;
    use dedens_proto::{Class, Message, Opcode, Question, Record, Ttl};
    use dedens_testkit::dns;

    use super::*;

    /// An UPDATE of `example.` making `changes`.
    fn update(changes: Vec<Record<'static>>) -> Update<'static> {
        let mut message = Message::query(1, Question::new(dns("example."), RecordType::SOA));
        message.header.opcode = Opcode::UPDATE;
        message.authority = changes;
        Update::read(message).expect("an update")
    }

    /// An A record added at `owner`.
    fn adding(owner: &str) -> Record<'static> {
        let data = RData::A([192, 0, 2, 1].into());
        Record::new(dns(owner), Class::IN, Ttl::from_wire(60), &data)
    }

    /// The `RRset` of `rtype` at `owner` deleted (RFC 2136 §2.5.2), or the name when `rtype` is 255 (§2.5.3).
    fn deleting(owner: &str, rtype: u8) -> Record<'static> {
        let wire = [0, 0, rtype, 0, 255, 0, 0, 0, 0, 0, 0];
        let record = Record::from_wire(&wire)
            .expect("ANY, with no data")
            .0
            .record;
        Record {
            name: dns(owner),
            ..record.into_owned()
        }
    }

    fn key(name: &str) -> Key {
        Key::new(dns(name), Algorithm::HmacSha256, vec![1; 32]).expect("a key")
    }

    /// The changes `scope` permits among `names`, each an A record added there, the zone's `example.`.
    fn permitted(scope: &Scope, key: Option<&Key>, names: &[&str]) -> Vec<bool> {
        let permits = |name: &&str| scope.permits(&update(vec![adding(name)]), key);
        names.iter().map(permits).collect()
    }

    fn owned(owner: Owner, how: OwnerMatch) -> Scope {
        Scope::new(Some((owner, how)), [])
    }

    fn names(names: &[&str]) -> Owner {
        Owner::Names(names.iter().map(|name| dns(name)).collect())
    }

    /// Knot's `update-owner-match` (`match_name`): the name or below it is the default; `equal` the name alone,
    /// `sub` below it alone.
    #[test]
    fn the_owner_stands_to_a_name_as_the_match_says() {
        let at = ["a.example.", "www.a.example.", "b.example.", "A.Example."];
        let limit = |how| owned(names(&["a.example."]), how);
        let seen = |how| permitted(&limit(how), None, &at);
        assert_eq!(seen(OwnerMatch::SubOrEqual), [true, true, false, true]);
        assert_eq!(seen(OwnerMatch::Equal), [true, false, false, true]);
        assert_eq!(seen(OwnerMatch::Sub), [false, true, false, false]);
    }

    /// Knot's `match_pattern`: a `*` label stands for any one label, the others are the name's, whatever the case,
    /// and the owner has as many labels as the pattern.
    #[test]
    fn a_star_label_of_a_pattern_stands_for_any_one_label() {
        let scope = owned(names(&["*.dyn.example."]), OwnerMatch::Pattern);
        let at = [
            "a.dyn.example.",
            "A.DYN.example.",
            "a.b.dyn.example.",
            "dyn.example.",
            "a.stat.example.",
        ];
        assert_eq!(
            permitted(&scope, None, &at),
            [true, true, false, false, false]
        );
        let scope = owned(names(&["a.*.example.", "b.example."]), OwnerMatch::Pattern);
        let at = ["a.x.example.", "b.example.", "c.example."];
        assert_eq!(permitted(&scope, None, &at), [true, true, false]);
    }

    /// Knot's `update-owner`: `zone` limits to the zone's apex and below, `key` to the key's name and below, and a
    /// request with no key owns nothing by `key`.
    #[test]
    fn the_owner_is_the_zone_or_the_name_of_the_key() {
        let key = key("dyn.example.");
        let at = ["dyn.example.", "a.dyn.example.", "b.example."];
        let zone = owned(Owner::Zone, OwnerMatch::Sub);
        assert_eq!(permitted(&zone, None, &at), [true, true, true]);
        assert_eq!(
            permitted(&zone, None, &["example.", "a.example."]),
            [false, true]
        );
        let by_key = owned(Owner::Key, OwnerMatch::SubOrEqual);
        assert_eq!(permitted(&by_key, Some(&key), &at), [true, true, false]);
        assert_eq!(permitted(&by_key, None, &at), [false; 3]);
        let equal = owned(Owner::Key, OwnerMatch::Equal);
        assert_eq!(permitted(&equal, Some(&key), &at), [true, false, false]);
    }

    /// Knot's `update-type` (`match_type`): every change's type is in the list, the type of a deletion of a name
    /// being ANY; no list limits none.
    #[test]
    fn every_change_is_of_a_type_listed() {
        let scope = Scope::new(None, [RecordType::A, RecordType::TXT]);
        let permits = |changes| scope.permits(&update(changes), None);
        assert!(permits(vec![adding("a.example.")]));
        assert!(permits(vec![deleting("a.example.", 16)]), "TXT");
        assert!(!permits(vec![deleting("a.example.", 28)]), "AAAA");
        assert!(!permits(vec![deleting("a.example.", 255)]), "ANY");
        assert!(!permits(vec![
            adding("a.example."),
            deleting("a.example.", 28)
        ]));
        let all = Scope::new(None, []);
        assert!(all.permits(&update(vec![deleting("a.example.", 255)]), None));
    }

    /// Both limits hold at once, for each change; no update is permitted by a line whose scope it is not within
    /// though another line's network matches, the first line whose scope holds permits it.
    #[test]
    fn the_first_line_whose_scope_holds_permits_the_update() {
        let any: Network = "0.0.0.0/0".parse().expect("a network");
        let narrow = Grant::new([any], None).within(Scope::new(
            Some((names(&["a.example."]), OwnerMatch::Equal)),
            [RecordType::A],
        ));
        let wide = Grant::new([any], None);
        let from = "192.0.2.1".parse().expect("an address");
        let access = |grants: Vec<Grant>| ZoneAccess::default().with(Action::Update, grants);
        let changes = |name| update(vec![adding(name)]);
        let only = access(vec![narrow.clone()]);
        assert!(only.permits_update(from, None, &changes("a.example.")));
        assert!(!only.permits_update(from, None, &changes("b.example.")));
        let both = access(vec![narrow, wide]);
        assert!(both.permits_update(from, None, &changes("b.example.")));
        assert!(!access(Vec::new()).permits_update(from, None, &changes("a.example.")));
    }
}
