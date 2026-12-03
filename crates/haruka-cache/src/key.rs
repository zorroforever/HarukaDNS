use std::net::IpAddr;

use haruka_pipeline::CacheScopeKey;
use haruka_proto::{EcsSubnet, InboundProtocol, QueryContext, mask_ip};
use hickory_proto::rr::{DNSClass, RecordType};
use serde::{Deserialize, Serialize};

/// Default client subnet mask lengths when `CacheScopeKey::ClientSubnet` is enabled.
pub const DEFAULT_CLIENT_V4_SCOPE_PREFIX: u8 = 24;
pub const DEFAULT_CLIENT_V6_SCOPE_PREFIX: u8 = 56;

/// Policy-isolated DNS cache key constructed from query attributes and `CacheConfig.scope_by`.
///
/// Always includes `qname`, `qtype`, `qclass`, and `dnssec_flags` (DO/CD bits), plus
/// whichever optional dimensions are enabled in `scope_by` (`pipeline_node`, `ecs_subnet`,
/// `client_cidr`, `protocol`) to eliminate cross-ECS or cross-policy cache pollution.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopedCacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Bit 0: EDNS0 DO (DNSSEC OK), Bit 1: Header CD (Checking Disabled).
    pub dnssec_flags: u8,
    pub pipeline_node: Option<String>,
    pub ecs_subnet: Option<EcsSubnet>,
    pub client_cidr: Option<(IpAddr, u8)>,
    pub protocol: Option<InboundProtocol>,
}

impl ScopedCacheKey {
    /// Construct a `ScopedCacheKey` from an active `QueryContext`, cache `node_id`, and `scope_by`.
    pub fn from_context(ctx: &QueryContext, node_id: &str, scope_by: &[CacheScopeKey]) -> Self {
        let do_bit = ctx
            .request
            .edns
            .as_ref()
            .map(|e| u8::from(e.flags().dnssec_ok))
            .unwrap_or(0);
        let cd_bit = u8::from(ctx.request.metadata.checking_disabled) << 1;
        let dnssec_flags = do_bit | cd_bit;

        let pipeline_node = if scope_by.contains(&CacheScopeKey::PipelineNode) {
            Some(node_id.to_string())
        } else {
            None
        };

        let ecs_subnet = if scope_by.contains(&CacheScopeKey::Ecs) {
            ctx.ecs
        } else {
            None
        };

        let client_cidr = if scope_by.contains(&CacheScopeKey::ClientSubnet) {
            let prefix = match ctx.client_ip {
                IpAddr::V4(_) => DEFAULT_CLIENT_V4_SCOPE_PREFIX,
                IpAddr::V6(_) => DEFAULT_CLIENT_V6_SCOPE_PREFIX,
            };
            Some((mask_ip(ctx.client_ip, prefix), prefix))
        } else {
            None
        };

        let protocol = if scope_by.contains(&CacheScopeKey::Protocol) {
            Some(ctx.protocol)
        } else {
            None
        };

        Self {
            qname: ctx.current_qname_normalized(),
            qtype: u16::from(ctx.qtype),
            qclass: u16::from(ctx.qclass),
            dnssec_flags,
            pipeline_node,
            ecs_subnet,
            client_cidr,
            protocol,
        }
    }

    pub fn record_type(&self) -> RecordType {
        RecordType::from(self.qtype)
    }

    pub fn dns_class(&self) -> DNSClass {
        DNSClass::from(self.qclass)
    }

    /// Stable canonical string representation used by the Web Console / REST API for
    /// listing, eviction, and manual refresh.
    pub fn display_key(&self) -> String {
        let mut parts = vec![
            format!("{}|{}|c={}|df={}", self.qname, self.record_type(), self.qclass, self.dnssec_flags),
        ];
        if let Some(ref node) = self.pipeline_node {
            parts.push(format!("node={node}"));
        }
        if let Some(ecs) = self.ecs_subnet {
            parts.push(format!("ecs={}", ecs.to_cidr_string()));
        }
        if let Some((ip, prefix)) = self.client_cidr {
            parts.push(format!("client={ip}/{prefix}"));
        }
        if let Some(proto) = self.protocol {
            parts.push(format!("proto={}", proto.as_str()));
        }
        parts.join(";")
    }
}
