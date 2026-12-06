use crate::error::PolicyError;

/// Metadata about an embedded CageBox agent preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub command_hint: &'static str,
    pub toml: &'static str,
}

const DEFAULT_POLICY_TOML: &str = include_str!("../../../cagebox.toml");
const PRESET_CLAUDE_TOML: &str = include_str!("../../../presets/claude.toml");
const PRESET_CODEX_TOML: &str = include_str!("../../../presets/codex.toml");
const PRESET_OPENCODE_TOML: &str = include_str!("../../../presets/opencode.toml");
const PRESET_CURSOR_TOML: &str = include_str!("../../../presets/cursor.toml");
const PRESET_AGY_TOML: &str = include_str!("../../../presets/agy.toml");

const PRESETS: &[PresetInfo] = &[
    PresetInfo {
        name: "claude",
        description: "Anthropic Claude Code CLI (API-minimal egress, ephemeral ~/.claude overlay)",
        command_hint: "claude",
        toml: PRESET_CLAUDE_TOML,
    },
    PresetInfo {
        name: "codex",
        description: "OpenAI Codex CLI (API-minimal egress, ephemeral ~/.codex overlay)",
        command_hint: "codex",
        toml: PRESET_CODEX_TOML,
    },
    PresetInfo {
        name: "opencode",
        description: "OpenCode CLI (multi-provider egress with domain-bound API key forwarding)",
        command_hint: "opencode",
        toml: PRESET_OPENCODE_TOML,
    },
    PresetInfo {
        name: "cursor",
        description: "Cursor Agent CLI (Cursor API egress, ephemeral ~/.cursor overlay)",
        command_hint: "cursor-agent",
        toml: PRESET_CURSOR_TOML,
    },
    PresetInfo {
        name: "agy",
        description: "Antigravity CLI (Google AI / Cloud Code egress, ephemeral ~/.gemini overlay)",
        command_hint: "agy",
        toml: PRESET_AGY_TOML,
    },
];

/// Returns the default `cagebox.toml` template embedded in the binary.
pub fn default_policy_toml() -> &'static str {
    DEFAULT_POLICY_TOML
}

/// Lists all built-in agent presets.
pub fn list_presets() -> &'static [PresetInfo] {
    PRESETS
}

/// Loads the embedded TOML content for a named preset.
pub fn load_preset_toml(name: &str) -> Result<&'static str, PolicyError> {
    let key = name.trim().to_ascii_lowercase();
    PRESETS
        .iter()
        .find(|p| p.name == key)
        .map(|p| p.toml)
        .ok_or_else(|| PolicyError::UnknownPreset(name.to_string()))
}
