use cli_anything_ir::Effects;
use serde::Serialize;

/// Unified metadata entry for every user- and agent-invocable `cli-anything` operation.
///
/// Registered once in L3 (`cli-anything-engine`) and consumed by both L4 (`cli-anything-mcp`)
/// and L5 (`apps/cli-anything`) so tool families, safety metadata, and descriptions never drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ToolMeta {
    pub id: &'static str,
    pub family: &'static str,
    pub description: &'static str,
    pub effects: Effects,
    pub requires_deep: bool,
}

const ALL_TOOLS: &[ToolMeta] = &[
    ToolMeta {
        id: "inspect",
        family: "inspect",
        description: "Inventory a target artifact (HAR 1.2, OpenAPI JSON, or JS bundle) under policy guards",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "synthesize",
        family: "capture",
        description: "Scrub capture or spec input and persist a tamper-evident .cli-anything workspace",
        effects: Effects::Idempotent,
        requires_deep: false,
    },
    ToolMeta {
        id: "replay",
        family: "wire",
        description: "Replay workspace cassettes over local TCP and verify wire-level request/response parity",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "diff",
        family: "wire",
        description: "Run byte/semantic wire diff between expected and actual cassette JSONL files",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "generate",
        family: "codegen",
        description: "Compile a workspace TargetSpec IR into a standalone Rust CLI, SKILL.md, usage.kdl, and OpenCLI spec",
        effects: Effects::Idempotent,
        requires_deep: false,
    },
    ToolMeta {
        id: "gate",
        family: "verify",
        description: "Run all five deterministic verification gates and write reports/gate-report.json",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "score",
        family: "verify",
        description: "Validate a clispec v0.3 schema JSON file and compute its 0-100 conformance score",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "skill_lint",
        family: "verify",
        description: "Enforce SKILL.md word/token budgets, frontmatter hygiene, and command accuracy",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "selftest",
        family: "verify",
        description: "Execute planted-mutation checks proving wire, clispec, and skill gates catch broken artifacts",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "doctor",
        family: "workspace",
        description: "Check local Rust toolchain, git, default Clean-Room policy, and offline loopback replay capability",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
    ToolMeta {
        id: "obligations",
        family: "workspace",
        description: "Inspect coverage obligations and unresolved unknowns recorded in a workspace obligations.toml",
        effects: Effects::ReadOnly,
        requires_deep: false,
    },
];

/// Returns the canonical slice of all registered engine tools across all six families:
/// `inspect`, `capture`, `wire`, `codegen`, `verify`, and `workspace`.
pub fn all_tools() -> &'static [ToolMeta] {
    ALL_TOOLS
}

/// Looks up a single registered tool by its canonical `id`.
pub fn find_tool(id: &str) -> Option<&'static ToolMeta> {
    ALL_TOOLS.iter().find(|t| t.id == id)
}

/// Filters registered tools to the given family list (case-insensitive).
/// If `families` is empty, all tools are returned.
pub fn tools_for_families(families: &[String]) -> Vec<&'static ToolMeta> {
    if families.is_empty() {
        return ALL_TOOLS.iter().collect();
    }
    ALL_TOOLS
        .iter()
        .filter(|tool| families.iter().any(|f| f.eq_ignore_ascii_case(tool.family)))
        .collect()
}
