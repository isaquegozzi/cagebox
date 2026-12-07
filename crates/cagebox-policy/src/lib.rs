pub mod domain;
pub mod env;
pub mod error;
pub mod presets;
pub mod proxy;
pub mod sandbox;
pub mod schema;

pub use domain::{
    DomainRule, is_blocked_ip, parse_domain_allowlist, parse_domain_allowlist_with_options,
    validate_hostname,
};
pub use env::{EnvSanitizer, SanitizedEnv};
pub use error::PolicyError;
pub use presets::{PresetInfo, default_policy_toml, list_presets, load_preset_toml};
pub use proxy::{
    DnsResolver, EgressProxy, ProxyDecision, ProxyEvent, ProxyEventSink, SystemDnsResolver,
};
pub use sandbox::{
    AgentStateMode, ChildControlHandle, EnforcementReport, EnforcementTier, IsolationMode,
    ObservedMcpProcess, ResolvedPaths, SandboxOutcome, SandboxSpec,
};
pub use schema::{
    AgentStateSection, CageboxSection, EnvironmentMode, EnvironmentSection, FilesystemSection,
    HandoffSection, LinuxSection, MacosSection, NetworkAction, NetworkSection, Policy, RawPolicy,
    SnapshotSection, SpiralAction, SpiralSection, WindowsSection, WorkspaceSection, path_eq_ci,
    path_starts_with_ci, paths_overlap_ci,
};
