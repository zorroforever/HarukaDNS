pub mod context;
pub mod edns;
pub mod error;
pub mod modifier;
pub mod packet;
pub mod trace;

pub use context::{InboundProtocol, QueryContext};
pub use edns::{DEFAULT_EDNS_PAYLOAD_SIZE, EcsSubnet, extract_ecs, inject_ecs, mask_ip, strip_ecs};
pub use error::{ProtoWrapperError, ProtoWrapperResult};
pub use modifier::{
    TtlClampPolicy, clamp_ttl, default_cloudflare_cidrs, fisher_yates_shuffle, has_a_records,
    has_aaaa_records, is_svcb_or_https, is_type65, min_ttl, optimize_cloudflare_ips,
    optimize_cloudflare_ips_with_default_rng, query_is_svcb_or_https, query_is_type65, strip_aaaa,
};
pub use packet::{
    DnsPacket, PrimaryQuery, attach_redirect_cname, build_ip_response, build_noerror,
    build_null_ip, build_nxdomain, build_refused, build_response, build_servfail,
    extract_primary_query, extract_response_ips, normalize_domain_name, parse_fqdn,
    rcode_mnemonic, summarize_answers,
};
pub use trace::{QueryTrace, SpanStatus, TraceSpan, next_span_id};

pub use hickory_proto;
