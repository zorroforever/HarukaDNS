use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use crate::error::{ProtoWrapperError, ProtoWrapperResult};

/// Extracted primary question details from a DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryQuery {
    pub name: Name,
    /// Normalized lowercase domain name without a trailing dot (except root `.`).
    pub normalized_name: String,
    pub qtype: RecordType,
    pub qclass: DNSClass,
}

/// Zero-panic wrapper around a `hickory_proto::op::Message` and its wire conversion helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPacket {
    message: Message,
}

impl DnsPacket {
    /// Decode a DNS wire-format byte slice without panicking.
    pub fn from_bytes(bytes: &[u8]) -> ProtoWrapperResult<Self> {
        let message = Message::from_vec(bytes)
            .map_err(|err| ProtoWrapperError::Decode(err.to_string()))?;
        Ok(Self { message })
    }

    /// Wrap an existing `hickory_proto::op::Message`.
    pub fn from_message(message: Message) -> Self {
        Self { message }
    }

    /// Encode this DNS packet into wire-format bytes.
    pub fn to_bytes(&self) -> ProtoWrapperResult<Vec<u8>> {
        self.message
            .to_vec()
            .map_err(|err| ProtoWrapperError::Encode(err.to_string()))
    }

    /// Borrow the underlying `Message`.
    pub fn message(&self) -> &Message {
        &self.message
    }

    /// Mutably borrow the underlying `Message`.
    pub fn message_mut(&mut self) -> &mut Message {
        &mut self.message
    }

    /// Consume the wrapper and return the inner `Message`.
    pub fn into_message(self) -> Message {
        self.message
    }

    /// Extract the first question from the packet, if present.
    pub fn primary_query(&self) -> ProtoWrapperResult<PrimaryQuery> {
        extract_primary_query(&self.message)
    }

    /// Convenience constructor for a standard recursive query packet.
    pub fn new_query(
        id: u16,
        domain: &str,
        qtype: RecordType,
    ) -> ProtoWrapperResult<Self> {
        let name = parse_fqdn(domain)?;
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(name, qtype));
        Ok(Self { message: msg })
    }
}

impl From<Message> for DnsPacket {
    fn from(message: Message) -> Self {
        Self { message }
    }
}

impl From<DnsPacket> for Message {
    fn from(packet: DnsPacket) -> Self {
        packet.message
    }
}

/// Normalize a `Name` to lowercase without a trailing dot (root stays `"."`).
pub fn normalize_domain_name(name: &Name) -> String {
    let raw = name.to_ascii();
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Parse a domain string into a fully-qualified `Name` (ensuring trailing dot).
pub fn parse_fqdn(domain: &str) -> ProtoWrapperResult<Name> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(ProtoWrapperError::InvalidDomainName {
            name: domain.to_string(),
            reason: "domain name cannot be empty".to_string(),
        });
    }
    let fqdn = if trimmed.ends_with('.') {
        trimmed.to_string()
    } else {
        format!("{trimmed}.")
    };
    Name::from_str(&fqdn).map_err(|err| ProtoWrapperError::InvalidDomainName {
        name: domain.to_string(),
        reason: err.to_string(),
    })
}

/// Extract the primary question from a DNS `Message`.
pub fn extract_primary_query(msg: &Message) -> ProtoWrapperResult<PrimaryQuery> {
    let q = msg
        .queries
        .first()
        .ok_or(ProtoWrapperError::MissingQuestion)?;
    Ok(PrimaryQuery {
        name: q.name().clone(),
        normalized_name: normalize_domain_name(q.name()),
        qtype: q.query_type(),
        qclass: q.query_class(),
    })
}

/// Build a baseline DNS response matching `req` header, query section, and EDNS0 presence.
pub fn build_response(req: &Message, rcode: ResponseCode) -> Message {
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = rcode;
    resp.queries.clone_from(&req.queries);

    if let Some(req_edns) = &req.edns {
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(req_edns.max_payload().max(512));
        resp.set_edns(edns);
    }

    resp
}

/// Build a `NOERROR` response with the provided answer records.
pub fn build_noerror(req: &Message, answers: Vec<Record>) -> Message {
    let mut resp = build_response(req, ResponseCode::NoError);
    resp.add_answers(answers);
    resp
}

/// Build an `NXDOMAIN` response.
pub fn build_nxdomain(req: &Message) -> Message {
    build_response(req, ResponseCode::NXDomain)
}

/// Build a `REFUSED` response.
pub fn build_refused(req: &Message) -> Message {
    build_response(req, ResponseCode::Refused)
}

/// Build a `SERVFAIL` response.
pub fn build_servfail(req: &Message) -> Message {
    build_response(req, ResponseCode::ServFail)
}

/// Build a null-IP blocking response:
/// - `A` -> `0.0.0.0`
/// - `AAAA` -> `::`
/// - Other record types (e.g. `HTTPS`/`SVCB`) -> empty `NOERROR` (NODATA)
pub fn build_null_ip(req: &Message, ttl: u32) -> Message {
    let mut resp = build_response(req, ResponseCode::NoError);
    if let Some(q) = req.queries.first() {
        let name = q.name().clone();
        match q.query_type() {
            RecordType::A => {
                resp.add_answer(Record::from_rdata(
                    name,
                    ttl,
                    RData::A(A(Ipv4Addr::UNSPECIFIED)),
                ));
            }
            RecordType::AAAA => {
                resp.add_answer(Record::from_rdata(
                    name,
                    ttl,
                    RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                ));
            }
            _ => {}
        }
    }
    resp
}

/// Build a `NOERROR` response populated with IP addresses matching the request QTYPE.
pub fn build_ip_response(req: &Message, ips: &[IpAddr], ttl: u32) -> Message {
    let mut resp = build_response(req, ResponseCode::NoError);
    if let Some(q) = req.queries.first() {
        let name = q.name().clone();
        let qtype = q.query_type();
        for ip in ips {
            match (qtype, ip) {
                (RecordType::A, IpAddr::V4(v4)) => {
                    resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::A(A(*v4))));
                }
                (RecordType::AAAA, IpAddr::V6(v6)) => {
                    resp.add_answer(Record::from_rdata(
                        name.clone(),
                        ttl,
                        RData::AAAA(AAAA(*v6)),
                    ));
                }
                (RecordType::ANY, IpAddr::V4(v4)) => {
                    resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::A(A(*v4))));
                }
                (RecordType::ANY, IpAddr::V6(v6)) => {
                    resp.add_answer(Record::from_rdata(
                        name.clone(),
                        ttl,
                        RData::AAAA(AAAA(*v6)),
                    ));
                }
                _ => {}
            }
        }
    }
    resp
}

/// Restore the response question QNAME to `original_qname`, and prepend a CNAME record
/// `original_qname -> rewritten_qname` when the response status is `NOERROR` or `NXDOMAIN`.
pub fn attach_redirect_cname(
    resp: &mut Message,
    original_qname: &Name,
    rewritten_qname: &Name,
    cname_ttl: u32,
) {
    if let Some(q) = resp.queries.first_mut() {
        q.set_name(original_qname.clone());
    }

    if original_qname != rewritten_qname
        && matches!(
            resp.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        let cname = Record::from_rdata(
            original_qname.clone(),
            cname_ttl,
            RData::CNAME(CNAME(rewritten_qname.clone())),
        );
        resp.answers.insert(0, cname);
    }
}

/// Extract all `A` and `AAAA` IP addresses from the answer section of a DNS message.
pub fn extract_response_ips(msg: &Message) -> Vec<IpAddr> {
    msg.answers
        .iter()
        .filter_map(|rec| match &rec.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        })
        .collect()
}

/// Return the standard uppercase DNS RCODE mnemonic (e.g. `"NOERROR"`, `"NXDOMAIN"`, `"SERVFAIL"`).
pub fn rcode_mnemonic(rcode: ResponseCode) -> String {
    match rcode {
        ResponseCode::NoError => "NOERROR".to_string(),
        ResponseCode::FormErr => "FORMERR".to_string(),
        ResponseCode::ServFail => "SERVFAIL".to_string(),
        ResponseCode::NXDomain => "NXDOMAIN".to_string(),
        ResponseCode::NotImp => "NOTIMP".to_string(),
        ResponseCode::Refused => "REFUSED".to_string(),
        ResponseCode::YXDomain => "YXDOMAIN".to_string(),
        ResponseCode::YXRRSet => "YXRRSET".to_string(),
        ResponseCode::NXRRSet => "NXRRSET".to_string(),
        ResponseCode::NotAuth => "NOTAUTH".to_string(),
        ResponseCode::NotZone => "NOTZONE".to_string(),
        ResponseCode::BADVERS => "BADVERS".to_string(),
        ResponseCode::BADSIG => "BADSIG".to_string(),
        ResponseCode::BADKEY => "BADKEY".to_string(),
        ResponseCode::BADTIME => "BADTIME".to_string(),
        ResponseCode::BADMODE => "BADMODE".to_string(),
        ResponseCode::BADNAME => "BADNAME".to_string(),
        ResponseCode::BADALG => "BADALG".to_string(),
        ResponseCode::BADTRUNC => "BADTRUNC".to_string(),
        ResponseCode::BADCOOKIE => "BADCOOKIE".to_string(),
        other => other.to_string(),
    }
}

/// Format answer records as concise strings for trace summaries and logs.
pub fn summarize_answers(msg: &Message) -> Vec<String> {
    msg.answers
        .iter()
        .map(|rec| {
            format!(
                "{} {} {} {}",
                rec.name,
                rec.ttl,
                rec.record_type(),
                rec.data
            )
        })
        .collect()
}
