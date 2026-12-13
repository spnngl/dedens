# Comprehensive List of DNS RFCs

The Domain Name System (DNS) has evolved over decades through the Internet Engineering Task Force (IETF). While there are hundreds of RFCs touching on DNS, they can be broadly separated into the principal modern standards and the historical, operational, or niche extensions.

Plain-text copies of every RFC below are in [`archive/`](archive/); `just rfc-archive` downloads them again after this list changes.

---

## Part 1: Principal DNS RFCs (Modern Core)

These are the foundational RFCs required for modern DNS implementation, including core architecture, security, transport, and major features.

### Core Architecture & Implementation
* **[RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034):** Domain Names - Concepts and Facilities (The core architecture)
* **[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035):** Domain Names - Implementation and Specification (The core technical spec)
* **[RFC 1123](https://datatracker.ietf.org/doc/html/rfc1123):** Requirements for Internet Hosts - Application and Support (Section 6.1: DNS)
* **[RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982):** Serial Number Arithmetic (SOA serial comparison)
* **[RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995):** Incremental Zone Transfer in DNS (IXFR)
* **[RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996):** A Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY)
* **[RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136):** Dynamic Updates in the Domain Name System (DNS UPDATE)
* **[RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181):** Clarifications to the DNS Specification
* **[RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308):** Negative Caching of DNS Queries (Ncache)
* **[RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782):** A DNS RR for specifying the location of services (SRV)
* **[RFC 3152](https://datatracker.ietf.org/doc/html/rfc3152):** Delegation of IP6.ARPA (reverse lookup of IPv6 addresses)
* **[RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596):** DNS Extensions to Support IP Version 6 (AAAA records)
* **[RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597):** Handling of Unknown DNS Resource Record (RR) Types
* **[RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343):** Domain Name System (DNS) Case Insensitivity Clarification
* **[RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592):** The Role of Wildcards in the Domain Name System
* **[RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452):** Measures for Making DNS More Resilient against Forged Answers
* **[RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936):** DNS Zone Transfer Protocol (AXFR)
* **[RFC 6298](https://datatracker.ietf.org/doc/html/rfc6298):** Computing TCP's Retransmission Timer: the round-trip estimate and timeout the resolver keeps per authoritative server (D194)
* **[RFC 6604](https://datatracker.ietf.org/doc/html/rfc6604):** xNAME RCODE and Status Bits Clarification
* **[RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672):** DNAME Redirection in the DNS
* **[RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891):** Extension Mechanisms for DNS (EDNS0)
* **[RFC 7766](https://datatracker.ietf.org/doc/html/rfc7766):** DNS Transport over TCP - Implementation Requirements
* **[RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873):** Domain Name System (DNS) Cookies
* **[RFC 8109](https://datatracker.ietf.org/doc/html/rfc8109):** Initializing a DNS Resolver with Priming Queries
* **[RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482):** Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY
* **[RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914):** Extended DNS Errors
* **[RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945):** Secret Key Transaction Authentication for DNS (TSIG)
* **[RFC 9018](https://datatracker.ietf.org/doc/html/rfc9018):** Interoperable Domain Name System (DNS) Server Cookies
* **[RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460):** Service Binding and Parameter Specification via the DNS (SVCB and HTTPS RRs)
* **[RFC 9471](https://datatracker.ietf.org/doc/html/rfc9471):** DNS Glue Requirements in Referral Responses
* **[RFC 9499](https://datatracker.ietf.org/doc/html/rfc9499):** DNS Terminology (Obsoletes RFC 8499)
* **[RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520):** Negative Caching of DNS Resolution Failures
* **[RFC 9619](https://datatracker.ietf.org/doc/html/rfc9619):** In the DNS, QDCOUNT Is (Usually) One

### DNSSEC (DNS Security Extensions)
* **[RFC 3110](https://datatracker.ietf.org/doc/html/rfc3110):** RSA/SHA-1 SIGs and RSA KEYs in the DNS (RSA public key format)
* **[RFC 3225](https://datatracker.ietf.org/doc/html/rfc3225):** Indicating Resolver Support of DNSSEC (DO bit)
* **[RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033):** DNS Security Introduction and Requirements
* **[RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034):** Resource Records for the DNS Security Extensions
* **[RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035):** Protocol Modifications for the DNS Security Extensions
* **[RFC 4509](https://datatracker.ietf.org/doc/html/rfc4509):** Use of SHA-256 in DNSSEC Delegation Signer (DS) Resource Records
* **[RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011):** Automated Updates of DNSSEC Trust Anchors
* **[RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155):** DNSSEC Hashed Authenticated Denial of Existence (NSEC3)
* **[RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280):** Internet X.509 Public Key Infrastructure Certificate and CRL Profile (the certificates signing `root-anchors.xml`, RFC 9718 §3.2)
* **[RFC 5652](https://datatracker.ietf.org/doc/html/rfc5652):** Cryptographic Message Syntax (CMS) (the signature of `root-anchors.xml`, RFC 9718 §3.2)
* **[RFC 5702](https://datatracker.ietf.org/doc/html/rfc5702):** Use of SHA-2 Algorithms with RSA in DNSKEY and RRSIG Resource Records for DNSSEC
* **[RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605):** Elliptic Curve Digital Signature Algorithm (DSA) for DNSSEC
* **[RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840):** Clarifications and Implementation Notes for DNSSEC
* **[RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646):** Definition and Use of DNSSEC Negative Trust Anchors
* **[RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080):** Edwards-Curve Digital Security Algorithm (EdDSA) for DNSSEC
* **[RFC 8198](https://datatracker.ietf.org/doc/html/rfc8198):** Aggressive Use of DNSSEC-Validated Cache
* **[RFC 9077](https://datatracker.ietf.org/doc/html/rfc9077):** NSEC and NSEC3: TTLs and Aggressive Use
* **[RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276):** Guidance for NSEC3 Parameter Settings
* **[RFC 9364](https://datatracker.ietf.org/doc/html/rfc9364):** DNS Security Extensions (DNSSEC) (BCP 237, overview of the DNSSEC document set)
* **[RFC 9718](https://datatracker.ietf.org/doc/html/rfc9718):** DNSSEC Trust Anchor Publication for the Root Zone (Obsoletes RFC 7958)
* **[RFC 9824](https://datatracker.ietf.org/doc/html/rfc9824):** Compact Denial of Existence in DNSSEC
* **[RFC 9904](https://datatracker.ietf.org/doc/html/rfc9904):** DNSSEC Cryptographic Algorithm Recommendation Update Process (Obsoletes RFC 8624)
* **[RFC 9905](https://datatracker.ietf.org/doc/html/rfc9905):** Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms

### Encrypted Transport & Privacy
* **[RFC 6570](https://datatracker.ietf.org/doc/html/rfc6570):** URI Template, the form of a DoH server's address
* **[RFC 6585](https://datatracker.ietf.org/doc/html/rfc6585):** Additional HTTP Status Codes, the 431 of the health listener
* **[RFC 6690](https://datatracker.ietf.org/doc/html/rfc6690):** Constrained RESTful Environments (CoRE) Link Format, the list of resources DoC discovery reads
* **[RFC 7252](https://datatracker.ietf.org/doc/html/rfc7252):** The Constrained Application Protocol (CoAP), the carrier of DoC
* **[RFC 7641](https://datatracker.ietf.org/doc/html/rfc7641):** Observing Resources in CoAP (for the record: DoC does not use it)
* **[RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830):** The EDNS(0) Padding Option
* **[RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858):** Specification for DNS over Transport Layer Security (DoT)
* **[RFC 7959](https://datatracker.ietf.org/doc/html/rfc7959):** Block-Wise Transfers in CoAP
* **[RFC 8132](https://datatracker.ietf.org/doc/html/rfc8132):** PATCH and FETCH Methods for the Constrained Application Protocol (CoAP)
* **[RFC 8310](https://datatracker.ietf.org/doc/html/rfc8310):** Usage Profiles for DNS over TLS and DNS over DTLS
* **[RFC 8467](https://datatracker.ietf.org/doc/html/rfc8467):** Padding Policies for Extension Mechanisms for DNS (EDNS(0))
* **[RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484):** DNS Queries over HTTPS (DoH)
* **[RFC 8613](https://datatracker.ietf.org/doc/html/rfc8613):** Object Security for Constrained RESTful Environments (OSCORE), to protect DoC later
* **[RFC 8932](https://datatracker.ietf.org/doc/html/rfc8932):** Recommendations for DNS Privacy Service Operators
* **[RFC 9103](https://datatracker.ietf.org/doc/html/rfc9103):** DNS Zone Transfer over TLS (XoT)
* **[RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110):** HTTP Semantics, for DoH and the list downloads
* **[RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111):** HTTP Caching, the freshness of a DoH response
* **[RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112):** HTTP/1.1, the request heads of the health listener
* **[RFC 9113](https://datatracker.ietf.org/doc/html/rfc9113):** HTTP/2, the minimum DoH is recommended to run on
* **[RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114):** HTTP/3, DoH over QUIC
* **[RFC 9147](https://datatracker.ietf.org/doc/html/rfc9147):** The Datagram Transport Layer Security (DTLS) Protocol Version 1.3, to protect DoC later
* **[RFC 9156](https://datatracker.ietf.org/doc/html/rfc9156):** DNS Query Name Minimisation to Improve Privacy (Obsoletes RFC 7816)
* **[RFC 9175](https://datatracker.ietf.org/doc/html/rfc9175):** Constrained Application Protocol (CoAP): Echo, Request-Tag, and Token Processing, the Request-Tag that ties the blocks of a DoC response to their request
* **[RFC 9180](https://datatracker.ietf.org/doc/html/rfc9180):** Hybrid Public Key Encryption (HPKE), for ODoH
* **[RFC 9209](https://datatracker.ietf.org/doc/html/rfc9209):** The Proxy-Status HTTP Response Header Field, the errors of an ODoH proxy
* **[RFC 9230](https://datatracker.ietf.org/doc/html/rfc9230):** Oblivious DNS over HTTPS (ODoH, Experimental), optional, after DoH
* **[RFC 9221](https://datatracker.ietf.org/doc/html/rfc9221):** An Unreliable Datagram Extension to QUIC, only its transport parameter: DoQ uses streams, so no endpoint advertises datagram support
* **[RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250):** DNS over Dedicated QUIC Connections (DoQ)
* **[RFC 9461](https://datatracker.ietf.org/doc/html/rfc9461):** Service Binding Mapping for DNS Servers
* **[RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462):** Discovery of Designated Resolvers (DDR)
* **[RFC 9953](https://datatracker.ietf.org/doc/html/rfc9953):** DNS over the Constrained Application Protocol (DoC), for constrained IoT networks; experimental in dédéns, last of the transports

### Drafts and other texts

Not RFCs: a draft at one revision, a text at one commit, each linked by the URL `just rfc-archive` downloads (a text other than `.txt` by its file at that commit, not archived). The row of each is in the second table of [`coverage.md`](coverage.md).

* **[draft-denis-dprive-dnscrypt-11](https://www.ietf.org/archive/id/draft-denis-dprive-dnscrypt-11.txt):** The DNSCrypt Protocol (Internet-Draft, 23 July 2026), the revision the code is written from: both classical systems (`0x0001`, `0x0002`), PQDNSCrypt (`0x0003`, X-Wing, with resumption tickets) and Anonymized DNSCrypt
* **[DNSCRYPT-V2-PROTOCOL](https://raw.githubusercontent.com/DNSCrypt/dnscrypt-protocol/97c0e1176d030d3730423353b81857add35255f3/DNSCRYPT-V2-PROTOCOL.txt):** The DNSCrypt v2 protocol as published in 2023 (`dnscrypt-protocol` at `97c0e11`, before the draft replaced it), the text the draft's `0x0001` description is checked against
* **[draft-connolly-cfrg-xwing-kem-10](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-10.txt):** X-Wing: general-purpose hybrid post-quantum KEM (Internet-Draft, 2 March 2026), the revision the DNSCrypt draft cites: the KEM of PQDNSCrypt's `0x0003` (D101)
* **[draft-ietf-tls-ecdhe-mlkem-05](https://www.ietf.org/archive/id/draft-ietf-tls-ecdhe-mlkem-05.txt):** Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3 (Internet-Draft, 26 May 2026), the revision the code is written from: X25519MLKEM768, offered by every TLS session (D238)
* **[Kubernetes DNS-Based Service Discovery](https://github.com/kubernetes/dns/blob/618ea77a2caed9b3a0e5c48bc71e0d47fad3b9ff/docs/specification.md):** The Kubernetes DNS specification, version 1.1.0 (`kubernetes/dns` at `618ea77a`, last changed 14 October 2024): the records of a cluster domain's Services and endpoints (D221)

### Authentication, Linking, and Local Discovery
* **[RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698):** The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA
* **[RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762):** Multicast DNS (mDNS)
* **[RFC 6763](https://datatracker.ietf.org/doc/html/rfc6763):** DNS-Based Service Discovery (DNS-SD)
* **[RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659):** DNS Certification Authority Authorization (CAA) Resource Record (Obsoletes RFC 6844)
* **[RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976):** Message Digest for DNS Zones (ZONEMD)

---

## Part 2: Extra, Operational, Niche, and Old/Obsolete RFCs

This section includes older drafts that were superseded, informational RFCs, niche resource records, and operational guidelines that do not define the core modern protocol.

### Obsolete / Historical (The Predecessors)
* **[RFC 882](https://datatracker.ietf.org/doc/html/rfc882) / [RFC 883](https://datatracker.ietf.org/doc/html/rfc883):** The original DNS concepts and specifications (Obsoleted by 1034/1035)
* **[RFC 973](https://datatracker.ietf.org/doc/html/rfc973):** Domain System Changes and Observations (Obsoleted by 1034/1035)
* **[RFC 2065](https://datatracker.ietf.org/doc/html/rfc2065) / [RFC 2535](https://datatracker.ietf.org/doc/html/rfc2535):** Early/Obsolete versions of DNSSEC (Obsoleted by 4033/4034/4035)
* **[RFC 2671](https://datatracker.ietf.org/doc/html/rfc2671):** Original EDNS specification (Obsoleted by 6891)
* **[RFC 2672](https://datatracker.ietf.org/doc/html/rfc2672):** Non-Terminal DNS Name Redirection, original DNAME (Obsoleted by 6672)
* **[RFC 2845](https://datatracker.ietf.org/doc/html/rfc2845):** Original TSIG specification (Obsoleted by 8945)
* **[RFC 2915](https://datatracker.ietf.org/doc/html/rfc2915):** Original NAPTR specification (Obsoleted by 3401-3404)
* **[RFC 4641](https://datatracker.ietf.org/doc/html/rfc4641):** DNSSEC Operational Practices (Obsoleted by 6781)
* **[RFC 6844](https://datatracker.ietf.org/doc/html/rfc6844):** Original CAA specification (Obsoleted by 8659)
* **[RFC 7706](https://datatracker.ietf.org/doc/html/rfc7706):** Decreasing Access Time to Root Servers by Running One on Loopback (Obsoleted by 8806)
* **[RFC 7719](https://datatracker.ietf.org/doc/html/rfc7719):** Old DNS Terminology (Obsoleted by 8499)
* **[RFC 7816](https://datatracker.ietf.org/doc/html/rfc7816):** Experimental QNAME Minimisation (Obsoleted by 9156)
* **[RFC 8499](https://datatracker.ietf.org/doc/html/rfc8499):** DNS Terminology (Obsoleted by 9499)
* **[RFC 8624](https://datatracker.ietf.org/doc/html/rfc8624):** Algorithm Implementation Requirements and Usage Guidance for DNSSEC (Obsoleted by 9904)

### Operational Guidelines & Best Practices
* **[RFC 1591](https://datatracker.ietf.org/doc/html/rfc1591):** Domain Name System Structure and Delegation
* **[RFC 1912](https://datatracker.ietf.org/doc/html/rfc1912):** Common DNS Operational and Configuration Errors
* **[RFC 2182](https://datatracker.ietf.org/doc/html/rfc2182):** Selection and Operation of Secondary DNS Servers (BCP 16)
* **[RFC 3833](https://datatracker.ietf.org/doc/html/rfc3833):** Threat Analysis of the Domain Name System
* **[RFC 4697](https://datatracker.ietf.org/doc/html/rfc4697):** Observed DNS Resolution Misbehavior (BCP 123)
* **[RFC 5358](https://datatracker.ietf.org/doc/html/rfc5358):** Preventing Use of Recursive Nameservers in Reflector Attacks
* **[RFC 5625](https://datatracker.ietf.org/doc/html/rfc5625):** DNS Proxy Implementation Guidelines
* **[RFC 6303](https://datatracker.ietf.org/doc/html/rfc6303):** Locally Served DNS Zones
* **[RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761):** Special-Use Domain Names
* **[RFC 6781](https://datatracker.ietf.org/doc/html/rfc6781):** DNSSEC Operational Practices, Version 2
* **[RFC 6895](https://datatracker.ietf.org/doc/html/rfc6895):** Domain Name System (DNS) IANA Considerations
* **[RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686):** The ".onion" Special-Use Domain Name
* **[RFC 8375](https://datatracker.ietf.org/doc/html/rfc8375):** Special-Use Domain 'home.arpa.'
* **[RFC 8806](https://datatracker.ietf.org/doc/html/rfc8806):** Running a Root Server Local to a Resolver
* **[RFC 8901](https://datatracker.ietf.org/doc/html/rfc8901):** Multi-Signer DNSSEC Models
* **[RFC 8906](https://datatracker.ietf.org/doc/html/rfc8906):** A Common Operational Problem in DNS Servers: Failure to Communicate
* **[RFC 9199](https://datatracker.ietf.org/doc/html/rfc9199):** Considerations for Large Authoritative DNS Server Operators
* **[RFC 9210](https://datatracker.ietf.org/doc/html/rfc9210):** DNS Transport over TCP - Operational Requirements
* **[RFC 9476](https://datatracker.ietf.org/doc/html/rfc9476):** The .alt Special-Use Top-Level Domain
* **[RFC 9715](https://datatracker.ietf.org/doc/html/rfc9715):** IP Fragmentation Avoidance in DNS over UDP

### Internationalized Domain Names (IDN)
* **[RFC 3492](https://datatracker.ietf.org/doc/html/rfc3492):** Punycode: A Bootstring encoding of Unicode for IDNA
* **[RFC 5890](https://datatracker.ietf.org/doc/html/rfc5890):** IDNA: Definitions and Document Framework
* **[RFC 5891](https://datatracker.ietf.org/doc/html/rfc5891):** IDNA: Protocol
* **[RFC 5892](https://datatracker.ietf.org/doc/html/rfc5892):** IDNA: The Unicode Code Points
* **[RFC 5893](https://datatracker.ietf.org/doc/html/rfc5893):** IDNA: Right-to-Left Scripts
* **[RFC 5894](https://datatracker.ietf.org/doc/html/rfc5894):** IDNA: Background, Explanation, and Rationale
* **[RFC 5895](https://datatracker.ietf.org/doc/html/rfc5895):** Mapping Characters for IDNA2008

### Data Encodings
* **[RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648):** The Base16, Base32, and Base64 Data Encodings (base64 and hex in presentation format)

### Registration Data Access Protocol (RDAP)
* **[RFC 7095](https://datatracker.ietf.org/doc/html/rfc7095):** jCard: The JSON Format for vCard (the contacts of an RDAP entity)
* **[RFC 7480](https://datatracker.ietf.org/doc/html/rfc7480):** HTTP Usage in the Registration Data Access Protocol (RDAP)
* **[RFC 9082](https://datatracker.ietf.org/doc/html/rfc9082):** Registration Data Access Protocol (RDAP) Query Format
* **[RFC 9083](https://datatracker.ietf.org/doc/html/rfc9083):** JSON Responses for the Registration Data Access Protocol (RDAP)
* **[RFC 9224](https://datatracker.ietf.org/doc/html/rfc9224):** Finding the Authoritative Registration Data Access Protocol (RDAP) Service
* **[RFC 9537](https://datatracker.ietf.org/doc/html/rfc9537):** Redacted Fields in the Registration Data Access Protocol (RDAP) Response

### Specialized / Niche Resource Records & Extensions
* **[RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183):** New DNS RR Definitions (AFSDB, RP, X25, ISDN, RT)
* **[RFC 1706](https://datatracker.ietf.org/doc/html/rfc1706):** DNS NSAP Resource Records (Historic)
* **[RFC 1876](https://datatracker.ietf.org/doc/html/rfc1876):** A Means for Expressing Location Information in the Domain Name System (LOC)
* **[RFC 2930](https://datatracker.ietf.org/doc/html/rfc2930):** Secret Key Establishment for DNS (TKEY RR)
* **[RFC 2931](https://datatracker.ietf.org/doc/html/rfc2931):** DNS Request and Transaction Signatures (SIG(0))
* **[RFC 3007](https://datatracker.ietf.org/doc/html/rfc3007):** Secure Domain Name System (DNS) Dynamic Update
* **[RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123):** A DNS RR Type for Lists of Address Prefixes (APL)
* **[RFC 3403](https://datatracker.ietf.org/doc/html/rfc3403):** Dynamic Delegation Discovery System (DDDS) Part Three: The DNS Database (NAPTR)
* **[RFC 3645](https://datatracker.ietf.org/doc/html/rfc3645):** Generic Security Service Algorithm for Secret Key Transaction Authentication for DNS (GSS-TSIG)
* **[RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255):** Using DNS to Securely Publish Secure Shell (SSH) Key Fingerprints (SSHFP)
* **[RFC 4398](https://datatracker.ietf.org/doc/html/rfc4398):** Storing Certificates in the Domain Name System (CERT)
* **[RFC 4470](https://datatracker.ietf.org/doc/html/rfc4470):** Minimally Covering NSEC Records and DNSSEC On-line Signing
* **[RFC 5001](https://datatracker.ietf.org/doc/html/rfc5001):** DNS Name Server Identifier (NSID) Option
* **[RFC 6147](https://datatracker.ietf.org/doc/html/rfc6147):** DNS64: DNS Extensions for Network Address Translation from IPv6 Clients to IPv4 Servers
* **[RFC 7314](https://datatracker.ietf.org/doc/html/rfc7314):** Extension Mechanisms for DNS (EDNS) EXPIRE Option
* **[RFC 7344](https://datatracker.ietf.org/doc/html/rfc7344):** Automating DNSSEC Delegation Trust Maintenance (CDS/CDNSKEY)
* **[RFC 7553](https://datatracker.ietf.org/doc/html/rfc7553):** The Uniform Resource Identifier (URI) DNS Resource Record
* **[RFC 7828](https://datatracker.ietf.org/doc/html/rfc7828):** The edns-tcp-keepalive EDNS0 Option
* **[RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871):** Client Subnet in DNS Queries (EDNS Client Subnet)
* **[RFC 7929](https://datatracker.ietf.org/doc/html/rfc7929):** DNS-Based Authentication of Named Entities (DANE) Bindings for OpenPGP
* **[RFC 8078](https://datatracker.ietf.org/doc/html/rfc8078):** Managing DS Records from the Parent via CDS/CDNSKEY
* **[RFC 8145](https://datatracker.ietf.org/doc/html/rfc8145):** Signaling Trust Anchor Knowledge in DNSSEC
* **[RFC 8490](https://datatracker.ietf.org/doc/html/rfc8490):** DNS Stateful Operations (DSO)
* **[RFC 8509](https://datatracker.ietf.org/doc/html/rfc8509):** A Root Key Trust Anchor Sentinel for DNSSEC
* **[RFC 9567](https://datatracker.ietf.org/doc/html/rfc9567):** DNS Error Reporting (Report-Channel EDNS option)
* **[RFC 9615](https://datatracker.ietf.org/doc/html/rfc9615):** Automatic DNSSEC Bootstrapping Using Authenticated Signals from the Zone's Operator

### Assorted Informational & Experimental
* **[RFC 1101](https://datatracker.ietf.org/doc/html/rfc1101):** DNS Encoding of Network Names and Other Types
* **[RFC 1480](https://datatracker.ietf.org/doc/html/rfc1480):** The US Domain
* **[RFC 1535](https://datatracker.ietf.org/doc/html/rfc1535):** A Security Problem and Proposed Correction With Widely Deployed DNS Software
* **[RFC 1536](https://datatracker.ietf.org/doc/html/rfc1536):** Common DNS Implementation Errors and Suggested Fixes
* **[RFC 1713](https://datatracker.ietf.org/doc/html/rfc1713):** Tools for DNS debugging
* **[RFC 1794](https://datatracker.ietf.org/doc/html/rfc1794):** DNS Support for Load Balancing
* **[RFC 2317](https://datatracker.ietf.org/doc/html/rfc2317):** Classless IN-ADDR.ARPA delegation
* **[RFC 7129](https://datatracker.ietf.org/doc/html/rfc7129):** Authenticated Denial of Existence in the DNS
* **[RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020):** NXDOMAIN: There Really Is Nothing Underneath
* **[RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767):** Serving Stale Data to Improve DNS Resiliency


## Part 3: Internet-Drafts

Drafts that dedens implements, archived at the revision read, under the name of that revision (`archive/draft-NAME-NN.txt`, downloaded by `just rfc-archive`).

* **[draft-denis-dns-stamps-02](https://datatracker.ietf.org/doc/html/draft-denis-dns-stamps-02):** DNS Stamps (the `sdns://` strings that name a DNS server: DNSCrypt resolvers and Anonymized DNSCrypt relays are read)
