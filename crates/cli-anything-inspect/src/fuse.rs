//! Multi-target cross-synthesis: fuses a formal specification with live wire captures.
//!
//! Observed wire truth takes precedence whenever a conflict is detected, while preserving
//! all endpoints discovered from either source.

use cli_anything_ir::{AuthFlow, EndpointSpec, TargetSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Records a discrepancy between a formal specification and live wire observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FusionConflict {
    pub command_path: String,
    pub field: String,
    pub spec_value: String,
    pub wire_value: String,
}

/// Output of fusing a spec-derived [`TargetSpec`] with a wire-derived [`TargetSpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FusionResult {
    pub merged: TargetSpec,
    pub conflicts: Vec<FusionConflict>,
}

/// Merges `spec_based` and `wire_based`, trusting observed wire truth on conflicts and
/// preserving every endpoint from both inputs.
pub fn fuse_specs(spec_based: &TargetSpec, wire_based: &TargetSpec) -> FusionResult {
    let mut conflicts = Vec::new();

    let base_url = if !wire_based.base_url.is_empty() {
        if !spec_based.base_url.is_empty() && spec_based.base_url != wire_based.base_url {
            conflicts.push(FusionConflict {
                command_path: "<target>".to_string(),
                field: "base_url".to_string(),
                spec_value: spec_based.base_url.clone(),
                wire_value: wire_based.base_url.clone(),
            });
        }
        wire_based.base_url.clone()
    } else {
        spec_based.base_url.clone()
    };

    let auth = match (&spec_based.auth, &wire_based.auth) {
        (AuthFlow::PasswordLogin { .. }, AuthFlow::PasswordLogin { .. }) => wire_based.auth.clone(),
        (_, AuthFlow::PasswordLogin { .. }) => wire_based.auth.clone(),
        (AuthFlow::PasswordLogin { .. }, _) => spec_based.auth.clone(),
        (_, wire) if !matches!(wire, AuthFlow::None) => {
            if !matches!(spec_based.auth, AuthFlow::None) && spec_based.auth != wire_based.auth {
                conflicts.push(FusionConflict {
                    command_path: "<target>".to_string(),
                    field: "auth".to_string(),
                    spec_value: format!("{:?}", spec_based.auth),
                    wire_value: format!("{:?}", wire_based.auth),
                });
            }
            wire_based.auth.clone()
        }
        _ => spec_based.auth.clone(),
    };

    let mut extra_origins_set = BTreeSet::new();
    for o in &spec_based.extra_origins {
        if o != &base_url {
            extra_origins_set.insert(o.clone());
        }
    }
    for o in &wire_based.extra_origins {
        if o != &base_url {
            extra_origins_set.insert(o.clone());
        }
    }

    let mut matched_wire = vec![false; wire_based.endpoints.len()];
    let mut merged_endpoints = Vec::new();

    for spec_ep in &spec_based.endpoints {
        let wire_idx = find_matching_wire_endpoint(spec_ep, &wire_based.endpoints, &matched_wire);
        if let Some(idx) = wire_idx {
            matched_wire[idx] = true;
            let wire_ep = &wire_based.endpoints[idx];
            merged_endpoints.push(merge_endpoint(spec_ep, wire_ep, &mut conflicts));
        } else {
            merged_endpoints.push(spec_ep.clone());
        }
    }

    for (idx, wire_ep) in wire_based.endpoints.iter().enumerate() {
        if !matched_wire[idx] {
            merged_endpoints.push(wire_ep.clone());
        }
    }

    let mut unknowns = Vec::new();
    let mut seen_unknowns = BTreeSet::new();
    for u in wire_based.unknowns.iter().chain(spec_based.unknowns.iter()) {
        if seen_unknowns.insert(u.id.clone()) {
            unknowns.push(u.clone());
        }
    }

    let mut auth_alternatives = Vec::new();
    for alt in wire_based
        .auth_alternatives
        .iter()
        .chain(spec_based.auth_alternatives.iter())
    {
        if alt != &auth && !matches!(alt, AuthFlow::None) && !auth_alternatives.contains(alt) {
            auth_alternatives.push(alt.clone());
        }
    }

    let merged = TargetSpec {
        schema_version: wire_based.schema_version.max(spec_based.schema_version),
        cli_name: if wire_based.cli_name.is_empty() {
            spec_based.cli_name.clone()
        } else {
            wire_based.cli_name.clone()
        },
        version: wire_based.version.clone(),
        description: if spec_based.description.is_empty() {
            wire_based.description.clone()
        } else {
            spec_based.description.clone()
        },
        kind: wire_based.kind,
        policy: wire_based.policy,
        base_url,
        extra_origins: extra_origins_set.into_iter().collect(),
        auth,
        auth_alternatives,
        endpoints: merged_endpoints,
        unknowns,
    };

    FusionResult { merged, conflicts }
}

fn find_matching_wire_endpoint(
    spec_ep: &EndpointSpec,
    wire_eps: &[EndpointSpec],
    matched: &[bool],
) -> Option<usize> {
    // 1. Exact (method, path_template) match
    if let Some(idx) = wire_eps.iter().enumerate().position(|(i, w)| {
        !matched[i]
            && w.method.eq_ignore_ascii_case(&spec_ep.method)
            && w.path_template == spec_ep.path_template
    }) {
        return Some(idx);
    }

    // 2. Fallback: command_path match
    wire_eps
        .iter()
        .enumerate()
        .position(|(i, w)| !matched[i] && w.command_path == spec_ep.command_path)
}

fn merge_endpoint(
    spec_ep: &EndpointSpec,
    wire_ep: &EndpointSpec,
    conflicts: &mut Vec<FusionConflict>,
) -> EndpointSpec {
    let cmd_key = wire_ep.command_path.clone();

    if spec_ep.method != wire_ep.method {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "method".to_string(),
            spec_value: spec_ep.method.clone(),
            wire_value: wire_ep.method.clone(),
        });
    }
    if spec_ep.path_template != wire_ep.path_template {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "path_template".to_string(),
            spec_value: spec_ep.path_template.clone(),
            wire_value: wire_ep.path_template.clone(),
        });
    }
    if spec_ep.command_path != wire_ep.command_path {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "command_path".to_string(),
            spec_value: spec_ep.command_path.clone(),
            wire_value: wire_ep.command_path.clone(),
        });
    }
    if spec_ep.effects != wire_ep.effects {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "effects".to_string(),
            spec_value: format!("{:?}", spec_ep.effects),
            wire_value: format!("{:?}", wire_ep.effects),
        });
    }
    if spec_ep.destructive != wire_ep.destructive {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "destructive".to_string(),
            spec_value: spec_ep.destructive.to_string(),
            wire_value: wire_ep.destructive.to_string(),
        });
    }
    if spec_ep.cardinality != wire_ep.cardinality {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "cardinality".to_string(),
            spec_value: format!("{:?}", spec_ep.cardinality),
            wire_value: format!("{:?}", wire_ep.cardinality),
        });
    }
    if spec_ep.pagination != wire_ep.pagination {
        conflicts.push(FusionConflict {
            command_path: cmd_key.clone(),
            field: "pagination".to_string(),
            spec_value: format!("{:?}", spec_ep.pagination),
            wire_value: format!("{:?}", wire_ep.pagination),
        });
    }
    if spec_ep.idempotency_header != wire_ep.idempotency_header {
        conflicts.push(FusionConflict {
            command_path: cmd_key,
            field: "idempotency_header".to_string(),
            spec_value: format!("{:?}", spec_ep.idempotency_header),
            wire_value: format!("{:?}", wire_ep.idempotency_header),
        });
    }

    // Merge params: wire params first, then spec-only params
    let mut params = wire_ep.params.clone();
    let mut seen_flags: BTreeSet<String> = params.iter().map(|p| p.cli_flag.clone()).collect();
    for sp in &spec_ep.params {
        if seen_flags.insert(sp.cli_flag.clone()) {
            params.push(sp.clone());
        }
    }

    // Merge output fields: wire fields first, then spec-only fields
    let mut output_fields = wire_ep.output_fields.clone();
    let mut seen_fields: BTreeSet<String> = output_fields.iter().map(|f| f.name.clone()).collect();
    for sf in &spec_ep.output_fields {
        if seen_fields.insert(sf.name.clone()) {
            output_fields.push(sf.clone());
        }
    }

    // Merge static headers
    let mut static_headers = wire_ep.static_headers.clone();
    let mut seen_headers: BTreeSet<String> = static_headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    for (k, v) in &spec_ep.static_headers {
        if seen_headers.insert(k.to_ascii_lowercase()) {
            static_headers.push((k.clone(), v.clone()));
        }
    }

    // Merge evidence IDs
    let mut evidence_ids = wire_ep.evidence_ids.clone();
    for ev in &spec_ep.evidence_ids {
        if !evidence_ids.contains(ev) {
            evidence_ids.push(ev.clone());
        }
    }

    EndpointSpec {
        command_path: wire_ep.command_path.clone(),
        description: if spec_ep.description.is_empty() {
            wire_ep.description.clone()
        } else {
            spec_ep.description.clone()
        },
        method: wire_ep.method.clone(),
        path_template: wire_ep.path_template.clone(),
        effects: wire_ep.effects,
        output_kind: wire_ep.output_kind,
        cardinality: wire_ep.cardinality,
        pagination: wire_ep.pagination.clone(),
        destructive: wire_ep.destructive,
        idempotency_header: wire_ep.idempotency_header.clone(),
        static_headers,
        params,
        output_fields,
        media_type: wire_ep
            .media_type
            .clone()
            .or_else(|| spec_ep.media_type.clone()),
        evidence_ids,
    }
}
