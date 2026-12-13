//! R5 Offline Deterministic Skill Eval Harness (`run_workspace_skill_eval`).
//!
//! Verifies a workspace's generated `SKILL.md` offline without any LLM calls:
//! 1. `SKL001`–`SKL012` budget and accuracy linting,
//! 2. Recipe command resolution against `specs/clispec.v0.3.json`,
//! 3. Zero unredacted secrets across `SKILL.md` and `references/`,
//! 4. Clean offline `ReplayServer` execution over recorded workspace cassettes,
//! 5. Token/word efficiency metrics.

use crate::replay_verify::replay_workspace_cassettes;
use cli_anything_codegen::{SkillBudget, lint_skill};
use cli_anything_evidence::{ErrorKind, ToolError};
use cli_anything_ir::{CliSpecDocument, TargetSpec};
use cli_anything_wire::scan_for_unredacted_secrets;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Single deterministic eval case result in [`SkillEvalReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillEvalCaseResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregated offline skill evaluation report returned by [`run_workspace_skill_eval`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillEvalReport {
    pub passed: bool,
    pub pass_rate_pct: u8,
    pub skill_words: usize,
    pub skill_tokens: usize,
    pub cases: Vec<SkillEvalCaseResult>,
}

/// Runs the deterministic offline skill evaluation suite against `ws_dir`.
pub fn run_workspace_skill_eval(ws_dir: &Path) -> Result<SkillEvalReport, ToolError> {
    if !ws_dir.is_dir() {
        return Err(ToolError::new(
            ErrorKind::NotFound,
            format!("workspace directory '{}' does not exist", ws_dir.display()),
        ));
    }

    let target: Option<TargetSpec> = fs::read_to_string(ws_dir.join("specs/target-ir.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    let clispec_path = ws_dir.join("specs/clispec.v0.3.json");
    let clispec: CliSpecDocument = fs::read_to_string(&clispec_path)
        .map_err(|e| {
            ToolError::new(
                ErrorKind::NotFound,
                format!("cannot read '{}': {e}", clispec_path.display()),
            )
        })
        .and_then(|raw| {
            serde_json::from_str(&raw).map_err(|e| {
                ToolError::new(
                    ErrorKind::Usage,
                    format!("invalid clispec JSON in '{}': {e}", clispec_path.display()),
                )
            })
        })?;

    let skill_path = find_workspace_skill_md(ws_dir, target.as_ref()).ok_or_else(|| {
        ToolError::new(
            ErrorKind::NotFound,
            "generated SKILL.md not found under generated/skills/",
        )
        .with_hint("Run 'cli-anything generate <ws>' first")
    })?;

    let skill_md = fs::read_to_string(&skill_path).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to read '{}': {e}", skill_path.display()),
        )
    })?;

    let budget = SkillBudget::default();
    let lint = lint_skill(&skill_md, Some(&clispec), &budget);
    let skill_words = lint.body_words;
    let skill_tokens = lint.estimated_tokens;

    let mut cases = Vec::with_capacity(5);

    // 1. SKL001-SKL012 lint budget & accuracy check.
    cases.push(SkillEvalCaseResult {
        name: "skill_lint_budget".to_string(),
        passed: lint.passed,
        detail: if lint.passed {
            format!(
                "passed SKL001-SKL012 ({skill_words}/{} words, {skill_tokens}/{} tokens)",
                budget.max_body_words, budget.max_body_tokens
            )
        } else {
            let codes: Vec<&str> = lint.findings.iter().map(|f| f.code.as_str()).collect();
            format!("failed lint checks: {}", codes.join(", "))
        },
    });

    // 2. Every recipe command in fenced code blocks resolves in clispec.v0.3.json.
    let (recipes_checked, unresolved_recipes) = verify_recipe_commands(&skill_md, &clispec);
    let recipes_ok = unresolved_recipes.is_empty();
    cases.push(SkillEvalCaseResult {
        name: "recipe_commands_resolve".to_string(),
        passed: recipes_ok,
        detail: if recipes_ok {
            format!("{recipes_checked} recipe command(s) resolved in clispec.v0.3.json")
        } else {
            format!(
                "unresolved recipe command(s): {}",
                unresolved_recipes.join(", ")
            )
        },
    });

    // 3. Zero raw secrets in SKILL.md and sibling references/.
    let mut secret_hits = scan_for_unredacted_secrets(&skill_md);
    if let Some(refs_dir) = skill_path.parent().map(|p| p.join("references"))
        && refs_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&refs_dir)
    {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && let Ok(txt) = fs::read_to_string(&p)
            {
                secret_hits.extend(scan_for_unredacted_secrets(&txt));
            }
        }
    }
    let secrets_ok = secret_hits.is_empty();
    cases.push(SkillEvalCaseResult {
        name: "zero_raw_secrets".to_string(),
        passed: secrets_ok,
        detail: if secrets_ok {
            "0 unredacted secrets in SKILL.md and references/".to_string()
        } else {
            format!("detected {} secret hit(s)", secret_hits.len())
        },
    });

    // 4. Offline ReplayServer serves every recorded cassette cleanly.
    let replay = replay_workspace_cassettes(ws_dir);
    match replay {
        Ok(rep) => {
            cases.push(SkillEvalCaseResult {
                name: "offline_cassette_replay".to_string(),
                passed: rep.passed,
                detail: format!(
                    "replayed {} exchange(s), {} status matches, diff_matched={}",
                    rep.exchanges_replayed, rep.status_matches, rep.diff.matched
                ),
            });
        }
        Err(err) => {
            cases.push(SkillEvalCaseResult {
                name: "offline_cassette_replay".to_string(),
                passed: false,
                detail: format!("replay failed: {}", err.message),
            });
        }
    }

    // 5. Token efficiency check.
    let cmd_count = clispec.commands.len().max(1);
    let tokens_per_cmd = skill_tokens / cmd_count;
    let eff_ok = skill_words <= budget.max_body_words && skill_tokens <= budget.max_body_tokens;
    cases.push(SkillEvalCaseResult {
        name: "token_efficiency".to_string(),
        passed: eff_ok,
        detail: format!(
            "{skill_words} words, {skill_tokens} tokens across {cmd_count} commands (~{tokens_per_cmd} tokens/cmd)"
        ),
    });

    let passed_count = cases.iter().filter(|c| c.passed).count();
    let pass_rate_pct = ((passed_count * 100) / cases.len().max(1)) as u8;
    let passed = cases.iter().all(|c| c.passed);

    Ok(SkillEvalReport {
        passed,
        pass_rate_pct,
        skill_words,
        skill_tokens,
        cases,
    })
}

fn find_workspace_skill_md(ws_dir: &Path, target: Option<&TargetSpec>) -> Option<PathBuf> {
    if let Some(t) = target {
        let direct = ws_dir
            .join("generated/skills")
            .join(&t.cli_name)
            .join("SKILL.md");
        if direct.is_file() {
            return Some(direct);
        }
    }
    let skills_root = ws_dir.join("generated/skills");
    let rd = fs::read_dir(skills_root).ok()?;
    let mut candidates = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path().join("SKILL.md");
        if p.is_file() {
            candidates.push(p);
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

fn verify_recipe_commands(skill_md: &str, clispec: &CliSpecDocument) -> (usize, Vec<String>) {
    let known: BTreeSet<&str> = clispec.commands.iter().map(|c| c.name.as_str()).collect();
    let cli_name = clispec.name.as_str();

    let mut in_fence = false;
    let mut checked = 0usize;
    let mut unresolved = Vec::new();

    for line in skill_md.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.first().copied() != Some(cli_name) {
            continue;
        }

        // Collect leading non-flag subcommand tokens after `<cli_name>` (skipping leading global flags like `-o json`).
        let mut sub_tokens = Vec::new();
        let mut idx = 1usize;
        while idx < tokens.len() {
            let tok = tokens[idx];
            if tok == "|" || tok == "&&" || tok == ";" || tok == ">" {
                break;
            }
            if tok.starts_with('-') {
                // Skip flag and optional value if global flag appears before subcommand.
                if sub_tokens.is_empty()
                    && matches!(tok, "-o" | "--output" | "--base-url")
                    && idx + 1 < tokens.len()
                {
                    idx += 2;
                    continue;
                }
                break;
            }
            sub_tokens.push(tok);
            idx += 1;
        }

        if sub_tokens.is_empty() {
            continue;
        }
        checked += 1;

        // Match longest prefix against known commands (e.g. `todos list`, `schema`, `auth status`).
        let mut matched = false;
        for len in (1..=sub_tokens.len()).rev() {
            let candidate = sub_tokens[..len].join(" ");
            if known.contains(candidate.as_str())
                || candidate == "schema"
                || candidate == "completions"
                || candidate == "help"
            {
                matched = true;
                break;
            }
        }
        if !matched {
            unresolved.push(sub_tokens.join(" "));
        }
    }

    (checked, unresolved)
}
