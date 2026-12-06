//! Online source configuration is owned by VPP. These are packet-free adapters.
use crate::{ffi, ErrorCode, ProductCore, ProductError, Status};
use sakamoto_control_ipc::{
    DirectRuleBinary, DirectRuleFields, DomainMatchMode, DNS_MAX_ENDPOINTS, DNS_MAX_EXCEPTIONS,
    DNS_MAX_ROUTES, DOMAIN_MAX_ENTRIES, DOMAIN_MAX_LISTS, DOMAIN_NAME_BYTES,
    RULE_CONFIG_MAX_BINDINGS, RULE_CONFIG_MAX_EDGES, RULE_CONFIG_MAX_GROUPS,
    RULE_CONFIG_MAX_RULES, RULE_CONFIG_SCHEMA, RULE_EXPRESSION_MAX_BYTES,
    RULE_METADATA_NAME_BYTES, RULE_METADATA_SOURCE_BYTES,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigRule {
    pub present: u32,
    pub uid: u32,
    pub protocol: u32,
    pub direction: u32,
    pub action: u32,
    pub source_port: u32,
    pub destination_port: u32,
    pub reserved: u32,
    pub source_address: [u8; 4],
    pub destination_address: [u8; 4],
}

pub const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES;
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRule {
    pub version: u64,
    pub base_version: u64,
    pub uid: u32,
    pub network_context: u32,
    pub ifindex: u32,
    pub priority: u32,
    pub order: u32,
    pub family: u32,
    pub protocol: u32,
    pub direction: u32,
    pub action: u32,
    pub source_prefix: u32,
    pub destination_prefix: u32,
    pub source_port_first: u32,
    pub source_port_last: u32,
    pub destination_port_first: u32,
    pub destination_port_last: u32,
    pub reserved: u32,
    pub source_address: [u8; 16],
    pub destination_address: [u8; 16],
    pub expression_length: u32,
    pub expression: [u8; RULE_EXPRESSION_MAX_BYTES],
}
impl Default for DirectRule {
    fn default() -> Self {
        // All fields are integer scalars/arrays; zero is a valid empty request.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupEdge {
    pub group: u32,
    pub kind: u32,
    pub target: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleBinding {
    pub id: u32,
    pub uid: u32,
    pub kind: u32,
    pub target: u32,
    pub mode: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RuleGraph {
    pub group_count: u32,
    pub edge_count: u32,
    pub binding_count: u32,
    pub groups: [u32; RULE_CONFIG_MAX_GROUPS],
    pub edges: [GroupEdge; RULE_CONFIG_MAX_EDGES],
    pub bindings: [RuleBinding; RULE_CONFIG_MAX_BINDINGS],
}
impl Default for RuleGraph {
    fn default() -> Self {
        Self {
            group_count: 0,
            edge_count: 0,
            binding_count: 0,
            groups: [0; RULE_CONFIG_MAX_GROUPS],
            edges: [GroupEdge::default(); RULE_CONFIG_MAX_EDGES],
            bindings: [RuleBinding::default(); RULE_CONFIG_MAX_BINDINGS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DomainEntry {
    pub list: u32,
    pub mode: u32,
    pub length: u32,
    pub name: [u8; DOMAIN_NAME_BYTES],
}
impl Default for DomainEntry {
    fn default() -> Self {
        Self {
            list: 0,
            mode: 0,
            length: 0,
            name: [0; DOMAIN_NAME_BYTES],
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Domains {
    pub list_count: u32,
    pub entry_count: u32,
    pub entries: [DomainEntry; DOMAIN_MAX_ENTRIES],
}
impl Default for Domains {
    fn default() -> Self {
        Self {
            list_count: 0,
            entry_count: 0,
            entries: [DomainEntry::default(); DOMAIN_MAX_ENTRIES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceMetadata {
    pub name: [u8; RULE_METADATA_NAME_BYTES],
    pub source: [u8; RULE_METADATA_SOURCE_BYTES],
}
impl Default for SourceMetadata {
    fn default() -> Self {
        Self {
            name: [0; RULE_METADATA_NAME_BYTES],
            source: [0; RULE_METADATA_SOURCE_BYTES],
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigMetadata {
    pub rules: [SourceMetadata; RULE_CONFIG_MAX_RULES],
    pub lists: [SourceMetadata; DOMAIN_MAX_LISTS],
}
impl Default for ConfigMetadata {
    fn default() -> Self {
        Self {
            rules: [SourceMetadata::default(); RULE_CONFIG_MAX_RULES],
            lists: [SourceMetadata::default(); DOMAIN_MAX_LISTS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsEndpoint {
    pub transport: u32,
    pub family: u32,
    pub port: u32,
    pub reserved: u32,
    pub address: [u8; 16],
    pub identity: [u8; DOMAIN_NAME_BYTES],
}
impl Default for DnsEndpoint {
    fn default() -> Self {
        Self {
            transport: 0,
            family: 0,
            port: 0,
            reserved: 0,
            address: [0; 16],
            identity: [0; DOMAIN_NAME_BYTES],
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsRoute {
    pub count: u32,
    pub reserved: u32,
    pub candidates: [u32; DNS_MAX_ENDPOINTS],
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsException {
    pub match_kind: u32,
    pub target: u32,
    pub route: u32,
    pub length: u32,
    pub name: [u8; DOMAIN_NAME_BYTES],
}
impl Default for DnsException {
    fn default() -> Self {
        Self {
            match_kind: 0,
            target: 0,
            route: 0,
            length: 0,
            name: [0; DOMAIN_NAME_BYTES],
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsConfig {
    pub enabled: u32,
    pub family: u32,
    pub port: u32,
    pub reserved: u32,
    pub address: [u8; 16],
    pub endpoint_count: u32,
    pub route_count: u32,
    pub exception_count: u32,
    pub reserved2: u32,
    pub endpoints: [DnsEndpoint; DNS_MAX_ENDPOINTS],
    pub routes: [DnsRoute; DNS_MAX_ROUTES],
    pub exceptions: [DnsException; DNS_MAX_EXCEPTIONS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RuleConfigRequest {
    pub schema: u32,
    pub operation: u32,
    pub expected_saved_revision: u64,
    pub rule: ConfigRule,
    pub count: u32,
    pub reserved_full: u32,
    pub rules: [DirectRule; MAX_CONFIG_RULES],
    pub graph: RuleGraph,
    pub domains: Domains,
    pub metadata: ConfigMetadata,
    pub dns: DnsConfig,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RuleConfigStatus {
    pub generation: u64,
    pub saved_revision: u64,
    pub active_revision: u64,
    pub saved_rule_version: u64,
    pub active_rule_version: u64,
    pub result: u32,
    pub save_error: u32,
    pub compile_error: u32,
    pub reserved: u32,
    pub rule: ConfigRule,
    pub count: u32,
    pub active_count: u32,
    pub error_index: u32,
    pub compiler_status: u32,
    pub rules: [DirectRule; MAX_CONFIG_RULES],
    pub active_versions: [u64; MAX_CONFIG_RULES],
    pub graph: RuleGraph,
    pub domains: Domains,
    pub metadata: ConfigMetadata,
    pub dns: DnsConfig,
    pub active_dns: DnsConfig,
}

impl DirectRule {
    /// Convert a validated/parsed binary rule from `sakamoto-control-ipc` into the C FFI struct.
    pub fn from_binary(binary: DirectRuleBinary) -> Self {
        Self {
            version: binary.version,
            base_version: binary.base_version,
            uid: binary.uid,
            network_context: binary.network_context,
            ifindex: binary.ifindex,
            priority: binary.priority,
            order: binary.order,
            family: binary.family.raw(),
            protocol: binary.protocol,
            direction: binary.direction,
            action: binary.action,
            source_prefix: binary.src.prefix,
            destination_prefix: binary.dst.prefix,
            source_port_first: binary.sport_first,
            source_port_last: binary.sport_last,
            destination_port_first: binary.dport_first,
            destination_port_last: binary.dport_last,
            reserved: 0,
            source_address: binary.src.address,
            destination_address: binary.dst.address,
            expression_length: binary.expression_length,
            expression: binary.expression,
        }
    }

    /// A transient request text, not a Rust-owned saved configuration.
    pub fn parse(line: &str) -> Result<Self, &'static str> {
        let fields = DirectRuleFields::parse_raw(line)?;
        let binary = fields.to_binary()?;
        Ok(Self::from_binary(binary))
    }
}

impl RuleConfigRequest {
    /// Allocate the bounded complete source on the heap without a large
    /// temporary on a JNI or caller thread's stack.
    pub fn boxed() -> Box<Self> {
        let mut storage = Box::<Self>::new_uninit();
        // Every field is an integer or a fixed array of integer-only structs.
        let mut request = unsafe {
            storage.as_mut_ptr().write_bytes(0, 1);
            storage.assume_init()
        };
        request.schema = RULE_CONFIG_SCHEMA;
        request
    }
    /// Append one transient diagnostic input line; VPP validates graph semantics.
    pub fn push_line(&mut self, line: &str) -> Result<(), &'static str> {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.is_empty() {
            return Ok(());
        }
        let n = |i: usize| {
            f[i].parse::<u32>()
                .map_err(|_| "invalid unsigned graph field")
        };
        match f[0] {
            "lists" => {
                if f.len() != 2 || self.domains.list_count != 0 {
                    return Err("invalid list declaration");
                }
                let count = n(1)?;
                if count as usize > DOMAIN_MAX_LISTS {
                    return Err("too many domain lists");
                }
                self.domains.list_count = count;
            }
            "domain" => {
                if f.len() != 4 || self.domains.entry_count as usize >= DOMAIN_MAX_ENTRIES {
                    return Err("invalid domain fields/count");
                }
                let list = n(1)?;
                let mode = DomainMatchMode::parse_keyword(f[2])
                    .ok_or("invalid domain mode")?
                    .raw();
                let name = f[3].as_bytes();
                if list >= self.domains.list_count
                    || name.is_empty()
                    || name.len() > DOMAIN_NAME_BYTES - 2
                    || !name.is_ascii()
                {
                    return Err("invalid domain list/name; use ASCII A-labels");
                }
                let mut entry = DomainEntry {
                    list,
                    mode,
                    length: name.len() as u32,
                    ..Default::default()
                };
                entry.name[..name.len()].copy_from_slice(name);
                self.domains.entries[self.domains.entry_count as usize] = entry;
                self.domains.entry_count += 1;
            }
            "group" => {
                if f.len() != 2 || self.graph.group_count as usize == RULE_CONFIG_MAX_GROUPS {
                    return Err("invalid group count/fields");
                }
                self.graph.groups[self.graph.group_count as usize] = n(1)?;
                self.graph.group_count += 1;
            }
            "edge" => {
                if f.len() != 4 || self.graph.edge_count as usize == RULE_CONFIG_MAX_EDGES {
                    return Err("invalid edge count/fields");
                }
                self.graph.edges[self.graph.edge_count as usize] = GroupEdge {
                    group: n(1)?,
                    kind: n(2)?,
                    target: n(3)?,
                };
                self.graph.edge_count += 1;
            }
            "bind" => {
                if f.len() != 6 || self.graph.binding_count as usize == RULE_CONFIG_MAX_BINDINGS {
                    return Err("invalid binding count/fields");
                }
                self.graph.bindings[self.graph.binding_count as usize] = RuleBinding {
                    id: n(1)?,
                    uid: n(2)?,
                    kind: n(3)?,
                    target: n(4)?,
                    mode: n(5)?,
                };
                self.graph.binding_count += 1;
            }
            _ => {
                if self.count as usize == MAX_CONFIG_RULES {
                    return Err("too many source rules");
                }
                self.rules[self.count as usize] = DirectRule::parse(line)?;
                self.count += 1;
            }
        }
        Ok(())
    }
}

impl RuleConfigStatus {
    pub fn boxed() -> Box<Self> {
        let mut storage = Box::<Self>::new_uninit();
        // Every field is an integer or a fixed array of integer-only structs.
        let mut status = unsafe {
            storage.as_mut_ptr().write_bytes(0, 1);
            storage.assume_init()
        };
        status.error_index = u32::MAX;
        status
    }
}

impl Default for RuleConfigRequest {
    fn default() -> Self {
        Self {
            schema: RULE_CONFIG_SCHEMA,
            operation: 0,
            expected_saved_revision: 0,
            rule: ConfigRule::default(),
            count: 0,
            reserved_full: 0,
            rules: [DirectRule::default(); MAX_CONFIG_RULES],
            graph: RuleGraph::default(),
            domains: Domains::default(),
            metadata: ConfigMetadata::default(),
            dns: DnsConfig::default(),
        }
    }
}
impl Default for RuleConfigStatus {
    fn default() -> Self {
        Self {
            generation: 0,
            saved_revision: 0,
            active_revision: 0,
            saved_rule_version: 0,
            active_rule_version: 0,
            result: 0,
            save_error: 0,
            compile_error: 0,
            reserved: 0,
            rule: ConfigRule::default(),
            count: 0,
            active_count: 0,
            error_index: u32::MAX,
            compiler_status: 0,
            rules: [DirectRule::default(); MAX_CONFIG_RULES],
            graph: RuleGraph::default(),
            domains: Domains::default(),
            metadata: ConfigMetadata::default(),
            dns: DnsConfig::default(),
            active_dns: DnsConfig::default(),
            active_versions: [0; MAX_CONFIG_RULES],
        }
    }
}

impl ProductCore {
    pub fn rule_config(
        &mut self,
        request: &RuleConfigRequest,
    ) -> Result<RuleConfigStatus, ProductError> {
        self.rule_config_boxed(request).map(|status| *status)
    }

    pub fn rule_config_boxed(
        &mut self,
        request: &RuleConfigRequest,
    ) -> Result<Box<RuleConfigStatus>, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut status = RuleConfigStatus::boxed();
        let code = unsafe {
            ffi::sakamoto_product_session_rule_config(
                session.as_ptr(),
                self.generation,
                request,
                &mut *status,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status {
                    code: ErrorCode::from_raw(code),
                    error_detail:
                        "online VPP rule configuration request failed; query before retrying".into(),
                    ..Status::empty(self.generation)
                },
            });
        }
        Ok(status)
    }

    pub fn query_rule_config(&mut self) -> Result<RuleConfigStatus, ProductError> {
        self.rule_config(&RuleConfigRequest {
            schema: RULE_CONFIG_SCHEMA,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_domain_source_survives_the_request_adapter() {
        let mut request = RuleConfigRequest::default();
        request.push_line("lists 64").unwrap();
        request
            .push_line("domain 63 descendants Example.COM.")
            .unwrap();
        assert_eq!(request.domains.list_count, 64);
        assert_eq!(request.domains.entry_count, 1);
        let entry = request.domains.entries[0];
        assert_eq!((entry.list, entry.mode, entry.length), (63, 1, 12));
        assert_eq!(&entry.name[..12], b"Example.COM.");
        assert!(entry.name[12..].iter().all(|b| *b == 0));
        assert_eq!(std::mem::size_of::<DomainEntry>(), 268);
        assert_eq!(std::mem::size_of::<Domains>(), 68616);
        for bad in [
            "domain 64 exact a.example",
            "domain 0 glob a.example",
            "domain 0 exact é.example",
        ] {
            assert!(request.push_line(bad).is_err());
        }
    }
    #[test]
    fn expression_bytes_survive_the_request_adapter() {
        let line = "0 0 17 4294967295 4294967295 1 0 0 0 2 * * 0 65535 0 65535";
        let r = DirectRule::parse(&format!("{line} 0701000000030cffffffff02")).unwrap();
        assert_eq!(r.expression_length, 12);
        assert_eq!(
            &r.expression[..12],
            &[7, 1, 0, 0, 0, 3, 12, 255, 255, 255, 255, 2]
        );
        assert!(r.expression[12..].iter().all(|b| *b == 0));
        for hex in ["0".into(), "gg".into(), "aa".repeat(65), "éé".into()] {
            assert!(DirectRule::parse(&format!("{line} {hex}")).is_err());
        }
    }
    #[test]
    fn fixed_width_online_contract_retains_full_unsigned_rule_version() {
        assert_eq!(std::mem::size_of::<ConfigRule>(), 40);
        assert_eq!(std::mem::size_of::<DnsEndpoint>(), 288);
        assert_eq!(std::mem::size_of::<DnsRoute>(), 40);
        assert_eq!(std::mem::size_of::<DnsException>(), 272);
        assert_eq!(std::mem::size_of::<DnsConfig>(), 11376);
        assert_eq!(
            std::mem::size_of::<RuleConfigRequest>(),
            64 + 184 * MAX_CONFIG_RULES + 8976 + 68616 + 61440 + 11376
        );
        assert_eq!(
            std::mem::size_of::<RuleConfigStatus>(),
            112 + 192 * MAX_CONFIG_RULES + 8976 + 68616 + 61440 + 2 * 11376
        );
        let status = RuleConfigStatus {
            saved_rule_version: 0xfedc_ba98_7654_0001,
            ..Default::default()
        };
        assert_eq!(status.saved_rule_version >> 16, 0xfedc_ba98_7654);
        assert_eq!(status.saved_rule_version & 65535, 1);
    }
}
