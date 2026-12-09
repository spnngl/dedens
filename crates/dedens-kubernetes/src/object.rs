//! Services (`core/v1` `Service`, `ServiceSpec`, `ServicePort`), `EndpointSlices` (`discovery/v1` `EndpointSlice`,
//! `Endpoint`, `EndpointConditions`, `EndpointPort`) and Namespaces, mapped from k8s-openapi's types to the fields the
//! records of D221 need; any other field is ignored. k8s-openapi reads the JSON: a field it requires and finds absent
//! or `null` is its type's default here (an empty `addressType`, a Service port `0`), and an optional one `null` is
//! absent.
//!
//! The checks are the API server's own validation of the fields mapped (`kubernetes` at `1b2171b110b`,
//! `pkg/apis/core/validation`, `pkg/apis/discovery/validation`) made again at the boundary, except where listed here.
//! Names and port names are RFC 1123 §2.1 labels as Kubernetes writes them (`IsDNS1123Label`: lowercase letters,
//! digits and `-`, 63 bytes at most); an `ExternalName` is a domain name of such labels (`IsDNS1123Subdomain`, a
//! trailing dot allowed), an address of an `FQDN` slice one of at least two labels (`IsFullyQualifiedDomainName`); an
//! address is one of the slice's `addressType` that is none of the API's refusals for an endpoint
//! (`ValidateEndpointIP`: unspecified, loopback, link-local, link-local multicast), and an endpoint has one at least; a
//! port is 1 to 65535 of TCP, UDP or SCTP.
//!
//! What a failed check costs is what the field affects, per endpoint: a step coarser than `CoreDNS`
//! (`plugin/kubernetes/object/endpoint.go`, `endpointSliceToEndpoints`), which skips a bad address and keeps the rest
//! of the endpoint:
//!
//! - an endpoint without an address, one whose address is not of the slice's `addressType` or is one the API refuses
//!   for an endpoint, or whose hostname is not a label, and a slice port whose number, name or protocol fails, are
//!   dropped alone, each counted in [`EndpointSlice::dropped`];
//! - an object whose name, namespace or `kubernetes.io/service-name` label fails, a slice of an unknown `addressType`,
//!   and a Service whose `clusterIPs`, `externalName` or ports fail, mean nothing: the object is refused whole
//!   ([`Refusal`]).
//!
//! The checks differ from the API server's in these, each noted where it applies:
//!
//! - **A slice port's number** is checked here, not by the API (`discovery/validation` checks a port's name, protocol
//!   and uniqueness only; the number is a free `*int32`): `port: 0` is valid there and drops the port here.
//! - **IP text is strict.** Before Kubernetes 1.36 the API server accepts leading zeros in IPv4 octets (`010.0.0.1`)
//!   and IPv4-mapped text (`::ffff:10.0.0.1`) in an IPv4 slice's addresses and in `clusterIP(s)`
//!   (`apimachinery/pkg/util/validation/ip.go`, `IsValidIPForLegacyField`, `StrictIPCIDRValidation` off). `libc` reads
//!   such an octet as octal, so the same text names two addresses, and the mapped text is IPv4 for some software and
//!   IPv6 for the rest; `ip.go` says so. They are parsed as nothing: an endpoint of such an address is dropped, and a
//!   Service of such a `clusterIP` is refused. An IPv6 slice's address is strict in the API's own way
//!   (`IsValidIP`), which refuses the mapped text too.
//! - **Labels are lowercase only**, as `IsDNS1123Label`, and an `ExternalName`'s labels are bounded to 63 bytes
//!   where `IsDNS1123Subdomain` bounds only the whole name (`core/validation/validation.go:6723-6725`).
//! - **An unknown Service `type`** is read by its `clusterIPs`, as `CoreDNS` does, not refused.
//!
//! Not repeated here, each why:
//!
//! - **Uniqueness** of a port's name, and of a port's number and protocol, in a Service or a slice
//!   (`discovery/validation`, `validateServicePort`): this crate maps one object at a time, and step 06, which holds
//!   the objects together, deduplicates the records it makes of them.
//! - **The counts**: 100 addresses an endpoint, and the other limits of the API, are bounds on memory, which D223
//!   accepts leaving to the API server.
//! - **A Service's name as an `IsDNS1035Label`** (a letter first, unless the API's `RelaxedServiceNameValidation` is
//!   on): the check here is the RFC 1123 label, the relaxed superset, which names a Service the API once accepted.
//!
//! Of the labels of an object only `kubernetes.io/service-name` is read: step 06 selects by label on the server
//! (`labelSelector`), where `CoreDNS` selects too (D223).

use std::borrow::Borrow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

use dedens_proto::{MAX_LABEL_LEN, Name};
use k8s_openapi::api::core::v1 as core;
use k8s_openapi::api::discovery::v1 as discovery;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

/// The label naming an `EndpointSlice`'s Service (`discovery/v1` `LabelServiceName`).
const SERVICE_NAME: &str = "kubernetes.io/service-name";

/// The longest a namespace or a name is shown by a [`Refusal`]'s `Display`, in bytes of its escaped text: a DNS name's.
const MAX_SHOWN: usize = 253;

/// An object refused whole, for a field that makes it meaningless: who it is, as far as its metadata says, and why.
/// What a consumer holding a version of it does is drop that version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Refusal {
    namespace: Option<Box<str>>,
    name: Option<Box<str>>,
    reason: Invalid,
}

impl Refusal {
    fn new(meta: &ObjectMeta, reason: Invalid) -> Self {
        Self {
            namespace: meta.namespace.as_deref().map(Into::into),
            name: meta.name.as_deref().map(Into::into),
            reason,
        }
    }

    /// The namespace the object says it is in, as written.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// The object's name, as written: the key of the version a mirror holds, to drop.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The check the object failed.
    #[must_use]
    pub fn reason(&self) -> Invalid {
        self.reason
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(namespace) = self.namespace.as_deref() {
            shown(f, namespace)?;
            f.write_str("/")?;
        }
        shown(f, self.name.as_deref().unwrap_or(""))?;
        write!(f, ": {}", self.reason)
    }
}

/// `text` escaped, so that it stays on one line, and cut to [`MAX_SHOWN`] bytes: a refused name is unchecked.
fn shown(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    let mut left = MAX_SHOWN;
    for c in text.chars() {
        let size = c.escape_debug().map(char::len_utf8).sum::<usize>();
        let Some(rest) = left.checked_sub(size) else {
            return f.write_str("…");
        };
        left = rest;
        write!(f, "{}", c.escape_debug())?;
    }
    Ok(())
}

/// The check an object failed, one per field: what a refusal or a drop is counted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum Invalid {
    /// The name is absent or, of a Service or a Namespace, not a label.
    #[error("name not a label")]
    Name,
    /// The namespace is absent or not a label.
    #[error("namespace not a label")]
    Namespace,
    /// The Service's `clusterIPs` are neither addresses nor `None` alone.
    /// An address is strict IP text, so is `010.96.0.1`, which the API accepts before 1.36, not one.
    #[error("cluster ip not an address")]
    ClusterIp,
    /// The `externalName` is not a domain name.
    #[error("external name not a domain name")]
    ExternalName,
    /// A port number outside 1 to 65535: refusing a Service, dropping a slice's port.
    #[error("port outside 1 to 65535")]
    Port,
    /// A port name that is not a label: refusing a Service, dropping a slice's port.
    #[error("port name not a label")]
    PortName,
    /// A protocol other than TCP, UDP and SCTP: refusing a Service, dropping a slice's port.
    #[error("protocol not tcp, udp or sctp")]
    Protocol,
    /// The slice's `addressType` is none of `IPv4`, `IPv6` and `FQDN`.
    #[error("unknown address type")]
    AddressType,
    /// An endpoint has no address, or one that is not of the slice's address type as strict text, or one the API
    /// refuses for an endpoint (`ValidateEndpointIP`: unspecified, loopback, link-local, link-local multicast; an
    /// `FQDN` of one label): the endpoint is dropped.
    #[error("address missing, not of the slice's type or not allowed")]
    Address,
    /// An endpoint's hostname is not a label: the endpoint is dropped.
    #[error("hostname not a label")]
    Hostname,
    /// The slice's `kubernetes.io/service-name` label is not a label.
    #[error("service name not a label")]
    ServiceName,
}

impl Invalid {
    /// The check's name, for a metric label: lowercase letters and `_`, one per variant, which `Display` is not (it is
    /// a sentence).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Namespace => "namespace",
            Self::ClusterIp => "cluster_ip",
            Self::ExternalName => "external_name",
            Self::Port => "port",
            Self::PortName => "port_name",
            Self::Protocol => "protocol",
            Self::AddressType => "address_type",
            Self::Address => "address",
            Self::Hostname => "hostname",
            Self::ServiceName => "service_name",
        }
    }
}

/// A DNS label as Kubernetes writes names (RFC 1123 §2.1, `IsDNS1123Label`): 1 to 63 lowercase letters, digits and
/// `-`, neither first nor last a `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(Box<str>);

impl Label {
    /// The label's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Text that is not a [`Label`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a label of 1 to 63 lowercase letters, digits and inner '-'")]
pub struct LabelError;

impl FromStr for Label {
    type Err = LabelError;

    fn from_str(text: &str) -> Result<Self, LabelError> {
        let bytes = text.as_bytes();
        let valid = (1..=MAX_LABEL_LEN).contains(&bytes.len())
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-');
        if valid {
            Ok(Self(text.into()))
        } else {
            Err(LabelError)
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A map keyed by labels is looked up by the text of an object not mapped, a [`Refusal`]'s.
impl Borrow<str> for Label {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// The protocol of a port (`core/v1` `Protocol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// TCP, the API's default.
    Tcp,
    /// UDP.
    Udp,
    /// SCTP.
    Sctp,
}

impl Protocol {
    /// The protocol of `text`, TCP when absent.
    fn read(text: Option<&str>) -> Result<Self, Invalid> {
        match text {
            None | Some("TCP") => Ok(Self::Tcp),
            Some("UDP") => Ok(Self::Udp),
            Some("SCTP") => Ok(Self::Sctp),
            Some(_) => Err(Invalid::Protocol),
        }
    }
}

/// A Service (`core/v1` `Service`): its name and what its name stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    namespace: Label,
    name: Label,
    kind: ServiceKind,
    ports: Vec<ServicePort>,
}

impl Service {
    /// The namespace, `<ns>` of the Service's names.
    #[must_use]
    pub fn namespace(&self) -> &Label {
        &self.namespace
    }

    /// The name, `<svc>` of the Service's names.
    #[must_use]
    pub fn name(&self) -> &Label {
        &self.name
    }

    /// What the Service's name stands for.
    #[must_use]
    pub fn kind(&self) -> &ServiceKind {
        &self.kind
    }

    /// The ports, in the Service's order.
    #[must_use]
    pub fn ports(&self) -> &[ServicePort] {
        &self.ports
    }
}

/// What a Service's name stands for, by its `type` and `clusterIPs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceKind {
    /// A Service of any type but `ExternalName` (`ClusterIP`, `NodePort`, `LoadBalancer`, as `CoreDNS` reads an
    /// unknown one too): its `clusterIPs`, never none, both families of a dual-stack one.
    Cluster(Vec<IpAddr>),
    /// A headless Service, `clusterIP: None`: its name stands for its endpoints.
    Headless,
    /// An `ExternalName` Service: its `externalName`, absolute.
    External(Name<'static>),
    /// An `ExternalName` Service whose `externalName` is an IP address, strict text: D221 publishes nothing for it
    /// (`CoreDNS` neither), so no name is made of the address.
    ExternalAddress(IpAddr),
}

/// A port of a Service (`core/v1` `ServicePort`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePort {
    name: Option<Label>,
    protocol: Protocol,
    number: NonZeroU16,
}

impl ServicePort {
    /// The name, `None` for the unnamed port of a Service of one port.
    #[must_use]
    pub fn name(&self) -> Option<&Label> {
        self.name.as_ref()
    }

    /// The protocol.
    #[must_use]
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The port number the Service listens on.
    #[must_use]
    pub fn number(&self) -> NonZeroU16 {
        self.number
    }
}

/// An `EndpointSlice` (`discovery/v1` `EndpointSlice`): some endpoints of a Service, of one address type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointSlice {
    namespace: Label,
    name: Box<str>,
    service: Option<Label>,
    endpoints: Endpoints,
    ports: Vec<EndpointPort>,
    dropped: Vec<Invalid>,
}

impl EndpointSlice {
    /// The namespace, the Service's.
    #[must_use]
    pub fn namespace(&self) -> &Label {
        &self.namespace
    }

    /// The slice's own name, which no record holds: the key of its version.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The Service the slice belongs to, by its `kubernetes.io/service-name` label; `None` without one.
    #[must_use]
    pub fn service(&self) -> Option<&Label> {
        self.service.as_ref()
    }

    /// The endpoints, by the slice's address type.
    #[must_use]
    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// The ports of every endpoint of the slice.
    #[must_use]
    pub fn ports(&self) -> &[EndpointPort] {
        &self.ports
    }

    /// What was dropped from the slice, one check per endpoint or port that failed it: what the caller counts, the
    /// slice being otherwise as written. It describes this version of the slice, not the event: an update or a relist
    /// repeats a bad endpoint it did not change, so the caller keeps a gauge per slice, or counts when the list
    /// changes.
    #[must_use]
    pub fn dropped(&self) -> &[Invalid] {
        &self.dropped
    }
}

/// The endpoints of a slice, by its `addressType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoints {
    /// `IPv4`.
    Ipv4(Vec<Endpoint<Ipv4Addr>>),
    /// `IPv6`.
    Ipv6(Vec<Endpoint<Ipv6Addr>>),
    /// `FQDN`, deprecated, without semantics in Kubernetes: what dedens makes of it is step 06's (docs/TODECIDE.md).
    Fqdn(Vec<Endpoint<Name<'static>>>),
}

/// An endpoint of a slice (`discovery/v1` `Endpoint`), its addresses of type `A`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint<A> {
    addresses: Vec<A>,
    ready: bool,
    hostname: Option<Label>,
}

impl<A> Endpoint<A> {
    /// The addresses, never none (an endpoint without one is dropped, the API refusing it): one for those of the
    /// `EndpointSlice` controller, and `discovery/v1` lets a consumer use the first only
    /// (kubernetes/kubernetes#106267), which is for step 06 to say.
    #[must_use]
    pub fn addresses(&self) -> &[A] {
        &self.addresses
    }

    /// Whether the endpoint is ready: `conditions.ready` true or absent (the API's "nil should be interpreted as
    /// true", `CoreDNS` `endpointsliceReady`).
    #[must_use]
    pub fn ready(&self) -> bool {
        self.ready
    }

    /// The hostname, where the endpoint has one.
    #[must_use]
    pub fn hostname(&self) -> Option<&Label> {
        self.hostname.as_ref()
    }
}

/// A port of the endpoints of a slice (`discovery/v1` `EndpointPort`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointPort {
    name: Option<Label>,
    protocol: Protocol,
    number: Option<NonZeroU16>,
}

impl EndpointPort {
    /// The name, the Service port's; `None` when empty.
    #[must_use]
    pub fn name(&self) -> Option<&Label> {
        self.name.as_ref()
    }

    /// The protocol.
    #[must_use]
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The port number the endpoints listen on; `None` where the API allows none, a slice not of a Service.
    #[must_use]
    pub fn number(&self) -> Option<NonZeroU16> {
        self.number
    }
}

/// A Namespace (`core/v1` `Namespace`): a name `<ns>` of the cluster domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace {
    name: Label,
}

impl Namespace {
    /// The name.
    #[must_use]
    pub fn name(&self) -> &Label {
        &self.name
    }
}

impl TryFrom<&core::Service> for Service {
    type Error = Refusal;

    /// The Service, every field D221 needs checked.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when its name, namespace, `clusterIPs`, `externalName` or a port fails its check.
    fn try_from(service: &core::Service) -> Result<Self, Refusal> {
        typed_service(service).map_err(|reason| Refusal::new(&service.metadata, reason))
    }
}

impl TryFrom<&discovery::EndpointSlice> for EndpointSlice {
    type Error = Refusal;

    /// The slice, every field D221 needs checked; an endpoint or a port that fails dropped alone and counted.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when its name, namespace, `kubernetes.io/service-name` label or `addressType` fails its check.
    fn try_from(slice: &discovery::EndpointSlice) -> Result<Self, Refusal> {
        typed_slice(slice).map_err(|reason| Refusal::new(&slice.metadata, reason))
    }
}

impl TryFrom<&core::Namespace> for Namespace {
    type Error = Refusal;

    /// The Namespace, its name checked.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when its name is not a label.
    fn try_from(namespace: &core::Namespace) -> Result<Self, Refusal> {
        name(&namespace.metadata)
            .map(|name| Self { name })
            .map_err(|reason| Refusal::new(&namespace.metadata, reason))
    }
}

/// The object's name, a label.
fn name(meta: &ObjectMeta) -> Result<Label, Invalid> {
    meta.name
        .as_deref()
        .and_then(|name| name.parse().ok())
        .ok_or(Invalid::Name)
}

/// The object's namespace, a label.
fn namespace(meta: &ObjectMeta) -> Result<Label, Invalid> {
    meta.namespace
        .as_deref()
        .and_then(|namespace| namespace.parse().ok())
        .ok_or(Invalid::Namespace)
}

/// A domain name of labels (`IsDNS1123Subdomain`), a trailing dot allowed, taken as absolute.
fn domain(text: &str) -> Option<Name<'static>> {
    let text = text.strip_suffix('.').unwrap_or(text);
    if !text.split('.').all(|label| label.parse::<Label>().is_ok()) {
        return None;
    }
    Name::from_labels(text.split('.').map(str::as_bytes)).ok()
}

/// A domain name of at least two labels (`IsFullyQualifiedDomainName`), an address of an `FQDN` slice.
fn fqdn(text: &str) -> Option<Name<'static>> {
    domain(text).filter(|name| name.label_count() >= 2)
}

/// An address of an `IPv4` slice: strict text, without the leading zeros the API accepts before Kubernetes 1.36 (see
/// the module's docs), and none the API refuses for an endpoint: unspecified, loopback (`127.0.0.0/8`), link-local
/// (`169.254.0.0/16`) and link-local multicast (`224.0.0.0/24`), `ValidateEndpointIP`.
fn ipv4(text: &str) -> Option<Ipv4Addr> {
    text.parse::<Ipv4Addr>().ok().filter(|address| {
        !(address.is_unspecified()
            || address.is_loopback()
            || address.is_link_local()
            || matches!(address.octets(), [224, 0, 0, _]))
    })
}

/// An address of an `IPv6` slice: strict text, without the IPv4-mapped form (`IsValidIP`), and none the API refuses for
/// an endpoint: unspecified, loopback (`::1`), link-local (`fe80::/10`) and link-local multicast (`ValidateEndpointIP`,
/// Go's `IsLinkLocalMulticast`: scope 2 of any flags, `ff02::` to `ffe2::`, as its code has it, not as its comment).
fn ipv6(text: &str) -> Option<Ipv6Addr> {
    text.parse::<Ipv6Addr>().ok().filter(|address| {
        address.to_ipv4_mapped().is_none()
            && !(address.is_unspecified()
                || address.is_loopback()
                || address.is_unicast_link_local()
                || address.segments()[0] & 0xff0f == 0xff02)
    })
}

/// A `clusterIP`: strict text of either family, as an address of a slice is (see the module's docs).
fn cluster_ip(text: &str) -> Option<IpAddr> {
    match text.parse().ok()? {
        IpAddr::V6(address) if address.to_ipv4_mapped().is_some() => None,
        address => Some(address),
    }
}

/// A port number of 1 to 65535.
fn port(number: i32) -> Result<NonZeroU16, Invalid> {
    u16::try_from(number)
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or(Invalid::Port)
}

/// A port name: `None` when absent or empty, else a label.
fn port_name(name: Option<&str>) -> Result<Option<Label>, Invalid> {
    match name {
        None | Some("") => Ok(None),
        Some(name) => name
            .parse()
            .map(Some)
            .map_err(|LabelError| Invalid::PortName),
    }
}

/// The `Ok` items, the `Err` ones pushed to `dropped`.
fn kept<T>(items: impl Iterator<Item = Result<T, Invalid>>, dropped: &mut Vec<Invalid>) -> Vec<T> {
    items
        .filter_map(|item| item.map_err(|why| dropped.push(why)).ok())
        .collect()
}

fn typed_service(service: &core::Service) -> Result<Service, Invalid> {
    let (namespace, name) = (namespace(&service.metadata)?, name(&service.metadata)?);
    let absent = core::ServiceSpec::default();
    let spec = service.spec.as_ref().unwrap_or(&absent);
    let kind = match spec.type_.as_deref() {
        Some("ExternalName") => external(spec)?,
        // The API's default type, the three that have cluster IPs and any the API may add: `CoreDNS` reads every type
        // but `ExternalName` by them.
        _ => cluster(spec)?,
    };
    let ports = spec
        .ports
        .iter()
        .flatten()
        .map(|port_of| {
            Ok(ServicePort {
                name: port_name(port_of.name.as_deref())?,
                protocol: Protocol::read(port_of.protocol.as_deref())?,
                number: port(port_of.port)?,
            })
        })
        .collect::<Result<_, Invalid>>()?;
    Ok(Service {
        namespace,
        name,
        kind,
        ports,
    })
}

/// `clusterIPs`, else `clusterIP` alone (`CoreDNS` `ToService`): `None` alone for a headless Service, else addresses.
fn cluster(spec: &core::ServiceSpec) -> Result<ServiceKind, Invalid> {
    let ips = match (spec.cluster_ips.as_deref(), &spec.cluster_ip) {
        (Some(ips), _) if !ips.is_empty() => ips,
        (_, Some(ip)) => std::slice::from_ref(ip),
        _ => return Err(Invalid::ClusterIp),
    };
    if let [none] = ips
        && none == "None"
    {
        return Ok(ServiceKind::Headless);
    }
    ips.iter()
        .map(|ip| cluster_ip(ip).ok_or(Invalid::ClusterIp))
        .collect::<Result<_, _>>()
        .map(ServiceKind::Cluster)
}

/// The `externalName`: an address, or a domain name.
fn external(spec: &core::ServiceSpec) -> Result<ServiceKind, Invalid> {
    let text = spec.external_name.as_deref().ok_or(Invalid::ExternalName)?;
    match text.parse::<IpAddr>() {
        Ok(address) => Ok(ServiceKind::ExternalAddress(address)),
        Err(_) => domain(text)
            .map(ServiceKind::External)
            .ok_or(Invalid::ExternalName),
    }
}

fn typed_slice(slice: &discovery::EndpointSlice) -> Result<EndpointSlice, Invalid> {
    let namespace = namespace(&slice.metadata)?;
    let name = slice
        .metadata
        .name
        .as_deref()
        .filter(|name| !name.is_empty())
        .ok_or(Invalid::Name)?;
    let service = slice
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SERVICE_NAME))
        .map(|name| name.parse().map_err(|LabelError| Invalid::ServiceName))
        .transpose()?;
    let mut dropped = Vec::new();
    let endpoints = match slice.address_type.as_str() {
        "IPv4" => Endpoints::Ipv4(endpoints(slice, ipv4, &mut dropped)),
        "IPv6" => Endpoints::Ipv6(endpoints(slice, ipv6, &mut dropped)),
        "FQDN" => Endpoints::Fqdn(endpoints(slice, fqdn, &mut dropped)),
        _ => return Err(Invalid::AddressType),
    };
    let ports = kept(slice.ports.iter().flatten().map(slice_port), &mut dropped);
    Ok(EndpointSlice {
        namespace,
        name: name.into(),
        service,
        endpoints,
        ports,
        dropped,
    })
}

/// The slice's endpoints, each address read by `address` (`None`: not of the slice's type); the failing ones dropped.
fn endpoints<A>(
    slice: &discovery::EndpointSlice,
    address: impl Fn(&str) -> Option<A>,
    dropped: &mut Vec<Invalid>,
) -> Vec<Endpoint<A>> {
    kept(
        slice
            .endpoints
            .items()
            .iter()
            .map(|wire| endpoint(wire, &address)),
        dropped,
    )
}

/// A list that k8s-openapi types `Vec<T>` up to Kubernetes 1.35 and `Option<Vec<T>>` from 1.36
/// (`EndpointSlice::endpoints`), read the same whichever the minor the crate is built for (`.cargo/config.toml`).
pub trait Items<T> {
    /// The items, none for a `null` list.
    fn items(&self) -> &[T];
}

impl<T> Items<T> for Vec<T> {
    fn items(&self) -> &[T] {
        self
    }
}

impl<T> Items<T> for Option<Vec<T>> {
    fn items(&self) -> &[T] {
        self.as_deref().unwrap_or_default()
    }
}

fn endpoint<A>(
    endpoint: &discovery::Endpoint,
    address: impl Fn(&str) -> Option<A>,
) -> Result<Endpoint<A>, Invalid> {
    let addresses: Vec<A> = endpoint
        .addresses
        .iter()
        .map(|a| address(a).ok_or(Invalid::Address))
        .collect::<Result<_, _>>()?;
    if addresses.is_empty() {
        return Err(Invalid::Address);
    }
    Ok(Endpoint {
        addresses,
        ready: endpoint
            .conditions
            .as_ref()
            .and_then(|conditions| conditions.ready)
            .unwrap_or(true),
        hostname: endpoint
            .hostname
            .as_deref()
            .map(|name| name.parse().map_err(|LabelError| Invalid::Hostname))
            .transpose()?,
    })
}

fn slice_port(port_of: &discovery::EndpointPort) -> Result<EndpointPort, Invalid> {
    Ok(EndpointPort {
        name: port_name(port_of.name.as_deref())?,
        protocol: Protocol::read(port_of.protocol.as_deref())?,
        number: port_of.port.map(port).transpose()?,
    })
}
