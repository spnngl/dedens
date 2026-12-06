//! Services (`core/v1` `Service`, `ServiceSpec`, `ServicePort`), `EndpointSlices` (`discovery/v1` `EndpointSlice`,
//! `Endpoint`, `EndpointConditions`, `EndpointPort`) and Namespaces, as the API server writes them in JSON
//! (`kubernetes/api` at `2b6c3c950`), with only the fields the records of D221 need; any other field is ignored.
//!
//! The checks, the API server's own validation (`kubernetes` at `1b2171b110b`, `pkg/apis/core/validation`,
//! `pkg/apis/discovery/validation`) made again at the boundary: names and port names are RFC 1123 §2.1 labels as
//! Kubernetes writes them (`IsDNS1123Label`: lowercase letters, digits and `-`, 63 bytes at most); an `ExternalName` and
//! an address of an `FQDN` slice are domain names of such labels (`IsDNS1123Subdomain`, a trailing dot allowed); an
//! address is one of the slice's `addressType`; a port is 1 to 65535 of TCP, UDP or SCTP. An object failing one is
//! refused whole; `CoreDNS` skips a bad address and keeps the rest (`plugin/kubernetes/object/endpoint.go`,
//! `endpointSliceToEndpoints`).

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

use dedens_proto::{MAX_LABEL_LEN, Name};
use serde::Deserialize;

/// The label naming an `EndpointSlice`'s Service (`discovery/v1` `LabelServiceName`).
const SERVICE_NAME: &str = "kubernetes.io/service-name";

/// An API object dedens reads: one item of a list, or the object of a watch event.
pub trait Object: Sized {
    /// Reads one object from its JSON, every field checked.
    ///
    /// # Errors
    ///
    /// [`ObjectError::Json`] when `json` is not the object's JSON, [`ObjectError::Refused`] when a field fails its
    /// check.
    fn read(json: &[u8]) -> Result<Self, ObjectError>;
}

/// An object that could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObjectError {
    /// Not the object's JSON: the stream is not the API server's.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// The object's JSON, with a field that fails its check.
    #[error("refused {0}")]
    Refused(Refusal),
}

/// An object refused whole: who it is, as far as its metadata says, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    namespace: Option<Box<str>>,
    name: Option<Box<str>>,
    version: Option<ResourceVersion>,
    reason: Invalid,
}

impl Refusal {
    fn new(meta: &WireMeta, reason: Invalid) -> Self {
        Self {
            namespace: meta.namespace.as_deref().map(Into::into),
            name: meta.name.as_deref().map(Into::into),
            version: meta.version().ok(),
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

    /// The object's resource version, where it has one: a watch resumes after it.
    #[must_use]
    pub fn version(&self) -> Option<&ResourceVersion> {
        self.version.as_ref()
    }

    /// The check the object failed.
    #[must_use]
    pub fn reason(&self) -> Invalid {
        self.reason
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let namespace = self.namespace.as_deref().unwrap_or("");
        let name = self.name.as_deref().unwrap_or("");
        write!(f, "{namespace}/{name}: {}", self.reason)
    }
}

/// The check an object failed, one per field: what a refusal is counted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum Invalid {
    /// The name is absent or, of a Service or a Namespace, not a label.
    #[error("name not a label")]
    Name,
    /// The namespace is absent or not a label.
    #[error("namespace not a label")]
    Namespace,
    /// The resource version is absent or empty.
    #[error("no resource version")]
    Version,
    /// The Service's `type` is none of `ClusterIP`, `NodePort`, `LoadBalancer` and `ExternalName`.
    #[error("unknown service type")]
    ServiceType,
    /// The Service's `clusterIPs` are neither addresses nor `None` alone.
    #[error("cluster ip not an address")]
    ClusterIp,
    /// The `externalName` is not a domain name.
    #[error("external name not a domain name")]
    ExternalName,
    /// A port number outside 1 to 65535.
    #[error("port outside 1 to 65535")]
    Port,
    /// A port name that is not a label.
    #[error("port name not a label")]
    PortName,
    /// A protocol other than TCP, UDP and SCTP.
    #[error("protocol not tcp, udp or sctp")]
    Protocol,
    /// The slice's `addressType` is none of `IPv4`, `IPv6` and `FQDN`.
    #[error("unknown address type")]
    AddressType,
    /// An endpoint's address is not of the slice's address type.
    #[error("address not of the slice's type")]
    Address,
    /// An endpoint's hostname is not a label.
    #[error("hostname not a label")]
    Hostname,
    /// The slice's `kubernetes.io/service-name` label is not a label.
    #[error("service name not a label")]
    ServiceName,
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

/// An object's or a list's resource version: opaque, never empty, where a watch resumes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceVersion(Box<str>);

impl ResourceVersion {
    /// The version, `None` when empty.
    pub(crate) fn new(text: &str) -> Option<Self> {
        (!text.is_empty()).then(|| Self(text.into()))
    }

    /// The version as the API server wrote it, for the `resourceVersion` parameter of a request.
    #[must_use]
    pub fn as_str(&self) -> &str {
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
    version: ResourceVersion,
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

    /// The resource version.
    #[must_use]
    pub fn version(&self) -> &ResourceVersion {
        &self.version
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
    /// A `ClusterIP`, `NodePort` or `LoadBalancer` Service: its `clusterIPs`, both families of a dual-stack one.
    Cluster(Vec<IpAddr>),
    /// A headless Service, `clusterIP: None`: its name stands for its endpoints.
    Headless,
    /// An `ExternalName` Service: its `externalName`, absolute.
    External(Name<'static>),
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
    version: ResourceVersion,
    service: Option<Label>,
    endpoints: Endpoints,
    ports: Vec<EndpointPort>,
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

    /// The resource version.
    #[must_use]
    pub fn version(&self) -> &ResourceVersion {
        &self.version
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
    /// The addresses, one for those of the `EndpointSlice` controller.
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
    version: ResourceVersion,
}

impl Namespace {
    /// The name.
    #[must_use]
    pub fn name(&self) -> &Label {
        &self.name
    }

    /// The resource version.
    #[must_use]
    pub fn version(&self) -> &ResourceVersion {
        &self.version
    }
}

impl Object for Service {
    fn read(json: &[u8]) -> Result<Self, ObjectError> {
        let wire: WireService = serde_json::from_slice(json)?;
        wire.typed()
            .map_err(|reason| ObjectError::Refused(Refusal::new(&wire.metadata, reason)))
    }
}

impl Object for EndpointSlice {
    fn read(json: &[u8]) -> Result<Self, ObjectError> {
        let wire: WireSlice = serde_json::from_slice(json)?;
        wire.typed()
            .map_err(|reason| ObjectError::Refused(Refusal::new(&wire.metadata, reason)))
    }
}

impl Object for Namespace {
    fn read(json: &[u8]) -> Result<Self, ObjectError> {
        let wire: WireNamespace = serde_json::from_slice(json)?;
        wire.typed()
            .map_err(|reason| ObjectError::Refused(Refusal::new(&wire.metadata, reason)))
    }
}

/// A domain name of labels (`IsDNS1123Subdomain`), a trailing dot allowed, taken as absolute.
fn domain(text: &str) -> Option<Name<'static>> {
    let text = text.strip_suffix('.').unwrap_or(text);
    if !text.split('.').all(|label| label.parse::<Label>().is_ok()) {
        return None;
    }
    Name::from_labels(text.split('.').map(str::as_bytes)).ok()
}

/// A port number of 1 to 65535.
fn port(number: i64) -> Result<NonZeroU16, Invalid> {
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

/// `ObjectMeta`, its fields D221 needs. Integers and strings where the API has them, so that only a stream that is
/// not the API server's fails to parse; the values are checked by the typed objects.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMeta {
    name: Option<String>,
    namespace: Option<String>,
    resource_version: Option<String>,
    labels: Option<BTreeMap<String, String>>,
}

impl WireMeta {
    fn version(&self) -> Result<ResourceVersion, Invalid> {
        self.resource_version
            .as_deref()
            .and_then(ResourceVersion::new)
            .ok_or(Invalid::Version)
    }

    fn name(&self) -> Result<Label, Invalid> {
        self.name
            .as_deref()
            .and_then(|name| name.parse().ok())
            .ok_or(Invalid::Name)
    }

    fn namespace(&self) -> Result<Label, Invalid> {
        self.namespace
            .as_deref()
            .and_then(|namespace| namespace.parse().ok())
            .ok_or(Invalid::Namespace)
    }
}

#[derive(Deserialize)]
struct WireService {
    metadata: WireMeta,
    #[serde(default)]
    spec: WireServiceSpec,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireServiceSpec {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(rename = "clusterIP")]
    cluster_ip: Option<String>,
    #[serde(rename = "clusterIPs")]
    cluster_ips: Option<Vec<String>>,
    external_name: Option<String>,
    ports: Option<Vec<WireServicePort>>,
}

#[derive(Deserialize)]
struct WireServicePort {
    name: Option<String>,
    protocol: Option<String>,
    #[serde(default)]
    port: i64,
}

impl WireService {
    fn typed(&self) -> Result<Service, Invalid> {
        let (namespace, name, version) = (
            self.metadata.namespace()?,
            self.metadata.name()?,
            self.metadata.version()?,
        );
        let spec = &self.spec;
        let kind = match spec.kind.as_deref() {
            // The API's default type.
            None | Some("ClusterIP" | "NodePort" | "LoadBalancer") => spec.cluster()?,
            Some("ExternalName") => ServiceKind::External(
                spec.external_name
                    .as_deref()
                    .and_then(domain)
                    .ok_or(Invalid::ExternalName)?,
            ),
            Some(_) => return Err(Invalid::ServiceType),
        };
        let ports = spec
            .ports
            .iter()
            .flatten()
            .map(|wire| {
                Ok(ServicePort {
                    name: port_name(wire.name.as_deref())?,
                    protocol: Protocol::read(wire.protocol.as_deref())?,
                    number: port(wire.port)?,
                })
            })
            .collect::<Result<_, Invalid>>()?;
        Ok(Service {
            namespace,
            name,
            version,
            kind,
            ports,
        })
    }
}

impl WireServiceSpec {
    /// `clusterIPs`, else `clusterIP` alone (`CoreDNS` `ToService`): `None` alone for a headless Service, else
    /// addresses.
    fn cluster(&self) -> Result<ServiceKind, Invalid> {
        let ips = match (&self.cluster_ips, &self.cluster_ip) {
            (Some(ips), _) if !ips.is_empty() => ips.as_slice(),
            (_, Some(ip)) => std::slice::from_ref(ip),
            _ => return Err(Invalid::ClusterIp),
        };
        if let [none] = ips
            && none == "None"
        {
            return Ok(ServiceKind::Headless);
        }
        ips.iter()
            .map(|ip| ip.parse().map_err(|_| Invalid::ClusterIp))
            .collect::<Result<_, _>>()
            .map(ServiceKind::Cluster)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSlice {
    metadata: WireMeta,
    address_type: Option<String>,
    endpoints: Option<Vec<WireEndpoint>>,
    ports: Option<Vec<WireEndpointPort>>,
}

#[derive(Deserialize)]
struct WireEndpoint {
    addresses: Option<Vec<String>>,
    #[serde(default)]
    conditions: WireConditions,
    hostname: Option<String>,
}

#[derive(Default, Deserialize)]
struct WireConditions {
    ready: Option<bool>,
}

#[derive(Deserialize)]
struct WireEndpointPort {
    name: Option<String>,
    protocol: Option<String>,
    port: Option<i64>,
}

impl WireSlice {
    fn typed(&self) -> Result<EndpointSlice, Invalid> {
        let namespace = self.metadata.namespace()?;
        let name = self
            .metadata
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or(Invalid::Name)?;
        let version = self.metadata.version()?;
        let endpoints = match self.address_type.as_deref() {
            Some("IPv4") => Endpoints::Ipv4(self.endpoints(|a| a.parse().ok())?),
            Some("IPv6") => Endpoints::Ipv6(self.endpoints(|a| a.parse().ok())?),
            Some("FQDN") => Endpoints::Fqdn(self.endpoints(domain)?),
            _ => return Err(Invalid::AddressType),
        };
        let ports = self
            .ports
            .iter()
            .flatten()
            .map(|wire| {
                Ok(EndpointPort {
                    name: port_name(wire.name.as_deref())?,
                    protocol: Protocol::read(wire.protocol.as_deref())?,
                    number: wire.port.map(port).transpose()?,
                })
            })
            .collect::<Result<_, Invalid>>()?;
        let service = self
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(SERVICE_NAME))
            .map(|name| name.parse().map_err(|LabelError| Invalid::ServiceName))
            .transpose()?;
        Ok(EndpointSlice {
            namespace,
            name: name.into(),
            version,
            service,
            endpoints,
            ports,
        })
    }

    /// The endpoints, each address read by `address` (`None`: not of the slice's type).
    fn endpoints<A>(
        &self,
        address: impl Fn(&str) -> Option<A>,
    ) -> Result<Vec<Endpoint<A>>, Invalid> {
        self.endpoints
            .iter()
            .flatten()
            .map(|wire| {
                Ok(Endpoint {
                    addresses: wire
                        .addresses
                        .iter()
                        .flatten()
                        .map(|a| address(a).ok_or(Invalid::Address))
                        .collect::<Result<_, _>>()?,
                    ready: wire.conditions.ready.unwrap_or(true),
                    hostname: wire
                        .hostname
                        .as_deref()
                        .map(|name| name.parse().map_err(|LabelError| Invalid::Hostname))
                        .transpose()?,
                })
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct WireNamespace {
    metadata: WireMeta,
}

impl WireNamespace {
    fn typed(&self) -> Result<Namespace, Invalid> {
        Ok(Namespace {
            name: self.metadata.name()?,
            version: self.metadata.version()?,
        })
    }
}
