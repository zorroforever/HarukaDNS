use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use hickory_proto::op::{Edns, Message};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{ProtoWrapperError, ProtoWrapperResult};

/// Default EDNS0 UDP payload size per DNS Flag Day 2020 recommendation (1232 bytes).
pub const DEFAULT_EDNS_PAYLOAD_SIZE: u16 = 1232;

/// Serializable representation of RFC 7871 EDNS Client Subnet (ECS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EcsSubnet {
    pub addr: IpAddr,
    pub source_prefix: u8,
    pub scope_prefix: u8,
}

impl EcsSubnet {
    /// Construct an ECS subnet, zeroing host bits outside `source_prefix` per RFC 7871 §6.
    pub fn new(addr: IpAddr, source_prefix: u8, scope_prefix: u8) -> ProtoWrapperResult<Self> {
        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if source_prefix > max_prefix {
            return Err(ProtoWrapperError::InvalidEcsPrefix {
                addr: addr.to_string(),
                prefix: source_prefix,
            });
        }
        if scope_prefix > max_prefix {
            return Err(ProtoWrapperError::InvalidEcsPrefix {
                addr: addr.to_string(),
                prefix: scope_prefix,
            });
        }
        Ok(Self {
            addr: mask_ip(addr, source_prefix),
            source_prefix,
            scope_prefix,
        })
    }

    /// Build a query ECS subnet from a client IP using default IPv4/IPv6 prefix lengths (e.g. /24, /56).
    pub fn from_client_ip(
        ip: IpAddr,
        v4_prefix: u8,
        v6_prefix: u8,
    ) -> ProtoWrapperResult<Self> {
        let prefix = match ip {
            IpAddr::V4(_) => v4_prefix,
            IpAddr::V6(_) => v6_prefix,
        };
        Self::new(ip, prefix, 0)
    }

    /// Parse a CIDR string such as `"114.114.114.0/24"` or `"240e::/56"` into an `EcsSubnet`.
    pub fn from_cidr(cidr: &str) -> ProtoWrapperResult<Self> {
        let net = IpNet::from_str(cidr.trim()).map_err(|err| ProtoWrapperError::InvalidCidr {
            cidr: cidr.to_string(),
            reason: err.to_string(),
        })?;
        Self::new(net.network(), net.prefix_len(), 0)
    }

    /// Convert to `hickory_proto` `ClientSubnet`.
    pub fn to_client_subnet(&self) -> ClientSubnet {
        ClientSubnet::new(self.addr, self.source_prefix, self.scope_prefix)
    }

    /// Convert from `hickory_proto` `ClientSubnet`.
    pub fn from_client_subnet(cs: &ClientSubnet) -> Self {
        let addr = mask_ip(cs.addr(), cs.source_prefix());
        Self {
            addr,
            source_prefix: cs.source_prefix(),
            scope_prefix: cs.scope_prefix(),
        }
    }

    /// Render as `addr/source_prefix` for cache scoping and trace display.
    pub fn to_cidr_string(&self) -> String {
        format!("{}/{}", self.addr, self.source_prefix)
    }
}

/// Mask host bits beyond `prefix_len`.
pub fn mask_ip(addr: IpAddr, prefix_len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix_len == 0 {
                0
            } else if prefix_len >= 32 {
                u32::MAX
            } else {
                !0u32 << (32 - prefix_len)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix_len == 0 {
                0
            } else if prefix_len >= 128 {
                u128::MAX
            } else {
                !0u128 << (128 - prefix_len)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Extract EDNS Client Subnet from a DNS message if present.
pub fn extract_ecs(msg: &Message) -> Option<EcsSubnet> {
    let edns = msg.edns.as_ref()?;
    match edns.option(EdnsCode::Subnet)? {
        EdnsOption::Subnet(cs) => Some(EcsSubnet::from_client_subnet(cs)),
        _ => None,
    }
}

/// Inject or replace the EDNS0 Client Subnet option on a DNS message.
pub fn inject_ecs(msg: &mut Message, ecs: EcsSubnet) {
    let edns = msg.edns.get_or_insert_with(|| {
        let mut e = Edns::new();
        e.set_version(0);
        e.set_max_payload(DEFAULT_EDNS_PAYLOAD_SIZE);
        e
    });
    edns.options_mut().remove(EdnsCode::Subnet);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ecs.to_client_subnet()));
}

/// Remove any EDNS0 Client Subnet option from a DNS message.
pub fn strip_ecs(msg: &mut Message) -> bool {
    let Some(edns) = msg.edns.as_mut() else {
        return false;
    };
    let had_ecs = edns.option(EdnsCode::Subnet).is_some();
    if had_ecs {
        edns.options_mut().remove(EdnsCode::Subnet);
    }
    had_ecs
}
