pub mod adblock;
pub mod domain_matcher;
pub mod error;
pub mod geodata;
pub mod hosts;
pub mod ip_trie;
pub mod redirect;
pub mod registry;

pub use adblock::{AdBlockDecision, AdBlockMatcher};
pub use domain_matcher::{DomainMatcher, SuffixTrie, normalize_rule_domain};
pub use error::{RulesError, RulesResult};
pub use geodata::{
    GeoCidr, GeoDomain, GeoDomainAttribute, GeoDomainType, GeoIp, GeoIpList, GeoSite, GeoSiteList,
    LoadedGeoIp, encode_geoip_list, encode_geosite_list, geo_cidr_from_ip, load_geoip_bytes,
    load_geoip_file, load_geosite_bytes, load_geosite_file,
};
pub use hosts::HostsMatcher;
pub use ip_trie::{IpPrefixSet, parse_ip_or_cidr};
pub use redirect::RedirectMatcher;
pub use registry::{
    CompiledRuleSet, QuickRuleAction, ReloadReport, RuleRegistry, RuleRegistrySnapshot,
    RuleSetMeta, RuleWatcherHandle, apply_quick_rule_action, write_file_atomic,
};
