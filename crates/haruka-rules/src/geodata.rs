use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prost::Message;

use crate::error::{RulesError, RulesResult};

/// V2Ray `Domain.Type` enum matching `v2ray.core.app.router.routercommon.Domain.Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum GeoDomainType {
    /// Substring match (`keyword:`).
    Plain = 0,
    /// Regular expression match (`regex:`).
    Regex = 1,
    /// Subdomain + self match (`domain:`).
    Domain = 2,
    /// Exact full match (`full:`).
    Full = 3,
}

/// Optional attribute on a V2Ray GeoSite `Domain` entry (e.g., `@cn`).
#[derive(Clone, PartialEq, Message)]
pub struct GeoDomainAttribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(oneof = "geo_domain_attribute::TypedValue", tags = "2, 3")]
    pub typed_value: Option<geo_domain_attribute::TypedValue>,
}

pub mod geo_domain_attribute {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum TypedValue {
        #[prost(bool, tag = "2")]
        BoolValue(bool),
        #[prost(int64, tag = "3")]
        IntValue(i64),
    }
}

/// Single domain rule inside a V2Ray `GeoSite` entry.
#[derive(Clone, PartialEq, Message)]
pub struct GeoDomain {
    #[prost(enumeration = "GeoDomainType", tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<GeoDomainAttribute>,
}

impl GeoDomain {
    pub fn kind(&self) -> GeoDomainType {
        GeoDomainType::try_from(self.r#type).unwrap_or(GeoDomainType::Plain)
    }

    pub fn has_attribute(&self, attr_key: &str) -> bool {
        self.attribute
            .iter()
            .any(|a| a.key.eq_ignore_ascii_case(attr_key))
    }
}

/// Single country/category entry inside `geosite.dat`.
#[derive(Clone, PartialEq, Message)]
pub struct GeoSite {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<GeoDomain>,
}

/// Root message of V2Ray `geosite.dat`.
#[derive(Clone, PartialEq, Message)]
pub struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoSite>,
}

/// Single CIDR entry inside a V2Ray `GeoIP` record.
#[derive(Clone, PartialEq, Message)]
pub struct GeoCidr {
    /// Raw 4-byte IPv4 or 16-byte IPv6 address in network byte order.
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}

impl GeoCidr {
    /// Convert raw V2Ray CIDR bytes + prefix length into an `ipnet::IpNet`.
    pub fn to_ip_net(&self) -> RulesResult<IpNet> {
        let prefix = u8::try_from(self.prefix).map_err(|_| RulesError::InvalidIpOrCidr {
            input: format!("prefix={}", self.prefix),
            reason: "prefix length exceeds u8".to_string(),
        })?;

        match self.ip.len() {
            4 => {
                let octets: [u8; 4] = self.ip.as_slice().try_into().unwrap();
                let net = Ipv4Net::new(Ipv4Addr::from(octets), prefix).map_err(|err| {
                    RulesError::InvalidIpOrCidr {
                        input: format!("{}/{prefix}", Ipv4Addr::from(octets)),
                        reason: err.to_string(),
                    }
                })?;
                Ok(IpNet::V4(net.trunc()))
            }
            16 => {
                let octets: [u8; 16] = self.ip.as_slice().try_into().unwrap();
                let net = Ipv6Net::new(Ipv6Addr::from(octets), prefix).map_err(|err| {
                    RulesError::InvalidIpOrCidr {
                        input: format!("{}/{prefix}", Ipv6Addr::from(octets)),
                        reason: err.to_string(),
                    }
                })?;
                Ok(IpNet::V6(net.trunc()))
            }
            other => Err(RulesError::InvalidIpOrCidr {
                input: format!("len={other}"),
                reason: format!("expected 4 or 16 IP bytes, got {other}"),
            }),
        }
    }

    /// Construct a `GeoCidr` from an `IpNet`.
    pub fn from_ip_net(net: IpNet) -> Self {
        match net {
            IpNet::V4(v4) => Self {
                ip: v4.network().octets().to_vec(),
                prefix: u32::from(v4.prefix_len()),
            },
            IpNet::V6(v6) => Self {
                ip: v6.network().octets().to_vec(),
                prefix: u32::from(v6.prefix_len()),
            },
        }
    }
}

/// Single country/category entry inside `geoip.dat`.
#[derive(Clone, PartialEq, Message)]
pub struct GeoIp {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub cidr: Vec<GeoCidr>,
    #[prost(bool, tag = "3")]
    pub reverse_match: bool,
}

/// Root message of V2Ray `geoip.dat`.
#[derive(Clone, PartialEq, Message)]
pub struct GeoIpList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoIp>,
}

/// Decoded GeoIP tag result including CIDRs and optional `reverse_match` flag.
#[derive(Debug, Clone)]
pub struct LoadedGeoIp {
    pub cidrs: Vec<IpNet>,
    pub reverse_match: bool,
}

/// Parse a `geosite.dat` byte slice and extract domains matching `tag`
/// (case-insensitive, supports optional `@attribute` suffix such as `"apple@cn"`).
pub fn load_geosite_bytes(
    bytes: &[u8],
    tag: &str,
    source_name: &str,
) -> RulesResult<Vec<GeoDomain>> {
    let list = GeoSiteList::decode(bytes)
        .map_err(|err| RulesError::GeoDataDecode(err.to_string()))?;

    let (base_tag, attr_filter) = split_tag_and_attr(tag);
    let entry = list
        .entry
        .into_iter()
        .find(|e| e.country_code.eq_ignore_ascii_case(base_tag))
        .ok_or_else(|| RulesError::GeoTagNotFound {
            source_name: source_name.to_string(),
            tag: tag.to_string(),
        })?;

    let domains = match attr_filter {
        Some(attr) => entry
            .domain
            .into_iter()
            .filter(|d| d.has_attribute(attr))
            .collect(),
        None => entry.domain,
    };

    Ok(domains)
}

/// Read and parse a `geosite.dat` file from disk for the requested `tag`.
pub fn load_geosite_file(path: &Path, tag: &str) -> RulesResult<Vec<GeoDomain>> {
    let bytes = std::fs::read(path).map_err(|source| RulesError::Io {
        path: path.display().to_string(),
        source,
    })?;
    load_geosite_bytes(&bytes, tag, &path.display().to_string())
}

/// Parse a `geoip.dat` byte slice and extract CIDRs matching `tag` (case-insensitive).
pub fn load_geoip_bytes(bytes: &[u8], tag: &str, source_name: &str) -> RulesResult<LoadedGeoIp> {
    let list =
        GeoIpList::decode(bytes).map_err(|err| RulesError::GeoDataDecode(err.to_string()))?;

    let entry = list
        .entry
        .into_iter()
        .find(|e| e.country_code.eq_ignore_ascii_case(tag.trim()))
        .ok_or_else(|| RulesError::GeoTagNotFound {
            source_name: source_name.to_string(),
            tag: tag.to_string(),
        })?;

    let mut cidrs = Vec::with_capacity(entry.cidr.len());
    for raw in &entry.cidr {
        cidrs.push(raw.to_ip_net()?);
    }

    Ok(LoadedGeoIp {
        cidrs,
        reverse_match: entry.reverse_match,
    })
}

/// Read and parse a `geoip.dat` file from disk for the requested `tag`.
pub fn load_geoip_file(path: &Path, tag: &str) -> RulesResult<LoadedGeoIp> {
    let bytes = std::fs::read(path).map_err(|source| RulesError::Io {
        path: path.display().to_string(),
        source,
    })?;
    load_geoip_bytes(&bytes, tag, &path.display().to_string())
}

/// Encode a `GeoSiteList` to protobuf bytes (useful for tests and GeoData generation).
pub fn encode_geosite_list(list: &GeoSiteList) -> Vec<u8> {
    list.encode_to_vec()
}

/// Encode a `GeoIpList` to protobuf bytes (useful for tests and GeoData generation).
pub fn encode_geoip_list(list: &GeoIpList) -> Vec<u8> {
    list.encode_to_vec()
}

/// Helper to build a `GeoCidr` from an `IpAddr` and prefix length.
pub fn geo_cidr_from_ip(ip: IpAddr, prefix: u8) -> GeoCidr {
    let bytes = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    GeoCidr {
        ip: bytes,
        prefix: u32::from(prefix),
    }
}

fn split_tag_and_attr(tag: &str) -> (&str, Option<&str>) {
    let trimmed = tag.trim();
    match trimmed.split_once('@') {
        Some((base, attr)) if !attr.is_empty() => (base.trim(), Some(attr.trim())),
        _ => (trimmed, None),
    }
}
