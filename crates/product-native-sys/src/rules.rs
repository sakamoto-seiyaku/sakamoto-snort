//! Fixed-size native rule layout. Core verifies these bounds against the wire model.
pub const DNS_MAX_ENDPOINTS: usize = 8;
pub const DNS_MAX_EXCEPTIONS: usize = 32;
pub const DNS_MAX_ROUTES: usize = 8;
pub const DOMAIN_MAX_ENTRIES: usize = 256;
pub const DOMAIN_MAX_LISTS: usize = 64;
pub const DOMAIN_NAME_BYTES: usize = 256;
pub const RULE_CONFIG_MAX_BINDINGS: usize = 128;
pub const RULE_CONFIG_MAX_EDGES: usize = 512;
pub const RULE_CONFIG_MAX_GROUPS: usize = 64;
pub const RULE_CONFIG_MAX_RULES: usize = 256;
pub const RULE_CONFIG_SCHEMA: u32 = 1;
pub const RULE_EXPRESSION_MAX_BYTES: usize = 64;
pub const RULE_METADATA_NAME_BYTES: usize = 64;
pub const RULE_METADATA_SOURCE_BYTES: usize = 128;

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
