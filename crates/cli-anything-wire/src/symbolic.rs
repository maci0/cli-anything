//! Tier 2: Pure-Rust Symbolic Regression & Deterministic Rule Recovery.
//!
//! Resolves numeric progressions (pagination offsets, retry backoff curves, timestamp/window
//! scaling) and string/cryptographic derivations (cookie-to-header propagation, bearer/affix
//! wrapping, Base64, SHA-256 hex) deterministically across 100% of captured samples with zero
//! LLM calls. Inputs that cannot be explained within tolerance return `None`, honestly
//! escalating to Tier 3 (`ResolutionTier::BoundedAgent`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use cli_anything_ir::{WireBody, WireExchange};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 3-Tier Resolution Hierarchy governing how protocol semantics are recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionTier {
    /// Tier 1: Pure deterministic engines (parsers, specs, AST, wire replay, diff, gates).
    Deterministic,
    /// Tier 2: Deterministic symbolic regression verified on 100% of captured cases, zero LLM.
    SymbolicRegression,
    /// Tier 3: Bounded coding agents invoked only for unresolved `ResidualUnknown`s behind Tier 1 gates.
    BoundedAgent,
}

/// Candidate symbolic families evaluated in Occam's-razor order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericFamily {
    /// `y = c`
    Constant,
    /// `y = a * x + b`
    Linear,
    /// `y = a * x^2 + b * x + c`
    Quadratic,
    /// `y = a * r^x`
    Exponential,
}

/// Recovered exact numeric formula verified against all observed `(x, y)` samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericFormula {
    pub family: NumericFamily,
    pub expression: String,
    pub coefficients: Vec<f64>,
    pub max_abs_error: f64,
    pub sample_count: usize,
}

impl NumericFormula {
    /// Evaluates the recovered symbolic formula at `x`.
    pub fn eval(&self, x: f64) -> f64 {
        match self.family {
            NumericFamily::Constant => self.coefficients.first().copied().unwrap_or(0.0),
            NumericFamily::Linear => {
                let a = self.coefficients.first().copied().unwrap_or(0.0);
                let b = self.coefficients.get(1).copied().unwrap_or(0.0);
                a * x + b
            }
            NumericFamily::Quadratic => {
                let a = self.coefficients.first().copied().unwrap_or(0.0);
                let b = self.coefficients.get(1).copied().unwrap_or(0.0);
                let c = self.coefficients.get(2).copied().unwrap_or(0.0);
                a * x * x + b * x + c
            }
            NumericFamily::Exponential => {
                let a = self.coefficients.first().copied().unwrap_or(0.0);
                let r = self.coefficients.get(1).copied().unwrap_or(1.0);
                a * r.powf(x)
            }
        }
    }
}

/// Searches candidate numeric symbolic families in Occam's-razor order:
/// `Constant` (`y = c`) -> `Linear` (`y = a*x + b`) -> `Exponential` (`y = a * r^x`) ->
/// `Quadratic` (`y = a*x^2 + b*x + c`).
///
/// Returns the simplest family whose worst-case absolute error across **all** samples is
/// `<= tolerance`, or `None` if no family explains the data (escalating to `BoundedAgent`).
pub fn infer_numeric_formula(samples: &[(f64, f64)], tolerance: f64) -> Option<NumericFormula> {
    if samples.is_empty() || !tolerance.is_finite() || tolerance < 0.0 {
        return None;
    }
    if samples
        .iter()
        .any(|(x, y)| !x.is_finite() || !y.is_finite())
    {
        return None;
    }

    if let Some(formula) = fit_constant(samples, tolerance) {
        return Some(formula);
    }
    if let Some(formula) = fit_linear(samples, tolerance) {
        return Some(formula);
    }
    if let Some(formula) = fit_exponential(samples, tolerance) {
        return Some(formula);
    }
    if let Some(formula) = fit_quadratic(samples, tolerance) {
        return Some(formula);
    }
    None
}

fn fit_constant(samples: &[(f64, f64)], tolerance: f64) -> Option<NumericFormula> {
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for &(_, y) in samples {
        if y < min_y {
            min_y = y;
        }
        if y > max_y {
            max_y = y;
        }
    }
    let raw_c = min_y + 0.5 * (max_y - min_y);
    let (c, err) = snap_if_valid([raw_c], tolerance, |coeffs| {
        max_error(samples, |_| coeffs[0])
    });
    if err <= tolerance {
        Some(NumericFormula {
            family: NumericFamily::Constant,
            expression: format!("y = {}", format_number(c[0])),
            coefficients: c.to_vec(),
            max_abs_error: err,
            sample_count: samples.len(),
        })
    } else {
        None
    }
}

fn fit_linear(samples: &[(f64, f64)], tolerance: f64) -> Option<NumericFormula> {
    if samples.len() < 2 {
        return None;
    }
    let (a, b) = linear_ols(samples)?;
    let (coeffs, err) = snap_if_valid([a, b], tolerance, |c| {
        max_error(samples, |x| c[0] * x + c[1])
    });
    if err <= tolerance {
        Some(NumericFormula {
            family: NumericFamily::Linear,
            expression: format_linear_expr(coeffs[0], coeffs[1]),
            coefficients: coeffs.to_vec(),
            max_abs_error: err,
            sample_count: samples.len(),
        })
    } else {
        None
    }
}

fn fit_exponential(samples: &[(f64, f64)], tolerance: f64) -> Option<NumericFormula> {
    if samples.len() < 2 {
        return None;
    }
    let first_y = samples.first()?.1;
    if first_y == 0.0 {
        return None;
    }
    let sign = if first_y > 0.0 { 1.0 } else { -1.0 };

    let mut stack_buf = [(0.0_f64, 0.0_f64); 32];
    let mut heap_buf = Vec::new();
    let log_samples: &[(f64, f64)] = if samples.len() <= stack_buf.len() {
        for (slot, &(x, y)) in stack_buf.iter_mut().zip(samples.iter()) {
            let scaled = y * sign;
            if scaled <= 0.0 {
                return None;
            }
            let ly = scaled.ln();
            if !ly.is_finite() {
                return None;
            }
            *slot = (x, ly);
        }
        &stack_buf[..samples.len()]
    } else {
        heap_buf.reserve(samples.len());
        for &(x, y) in samples {
            let scaled = y * sign;
            if scaled <= 0.0 {
                return None;
            }
            let ly = scaled.ln();
            if !ly.is_finite() {
                return None;
            }
            heap_buf.push((x, ly));
        }
        &heap_buf
    };

    let (slope, intercept) = linear_ols(log_samples)?;
    let r = slope.exp();
    let a = sign * intercept.exp();
    if !a.is_finite() || !r.is_finite() || r <= 0.0 {
        return None;
    }

    let (coeffs, err) = snap_if_valid([a, r], tolerance, |c| {
        if c[1] <= 0.0 {
            return f64::INFINITY;
        }
        max_error(samples, |x| c[0] * c[1].powf(x))
    });
    if err <= tolerance {
        Some(NumericFormula {
            family: NumericFamily::Exponential,
            expression: format!(
                "y = {} * {}^x",
                format_number(coeffs[0]),
                format_number(coeffs[1])
            ),
            coefficients: coeffs.to_vec(),
            max_abs_error: err,
            sample_count: samples.len(),
        })
    } else {
        None
    }
}

fn fit_quadratic(samples: &[(f64, f64)], tolerance: f64) -> Option<NumericFormula> {
    if samples.len() < 3 {
        return None;
    }

    // Center x around its mean for numerical stability on large domains (e.g. timestamps).
    let n = samples.len() as f64;
    let mx = samples.iter().map(|(x, _)| *x).sum::<f64>() / n;

    let mut s1 = 0.0;
    let mut s2 = 0.0;
    let mut s3 = 0.0;
    let mut s4 = 0.0;
    let mut sy = 0.0;
    let mut suy = 0.0;
    let mut su2y = 0.0;

    for &(x, y) in samples {
        let u = x - mx;
        let u2 = u * u;
        s1 += u;
        s2 += u2;
        s3 += u2 * u;
        s4 += u2 * u2;
        sy += y;
        suy += u * y;
        su2y += u2 * y;
    }

    // Solve normal equations for [c1, b1, a] in y = a*u^2 + b1*u + c1.
    let matrix = [[n, s1, s2], [s1, s2, s3], [s2, s3, s4]];
    let rhs = [sy, suy, su2y];
    let [c1, b1, a] = solve_3x3(matrix, rhs)?;

    // Expand back to original variable x: u = x - mx.
    let b = b1 - 2.0 * a * mx;
    let c = c1 - b1 * mx + a * mx * mx;
    if !a.is_finite() || !b.is_finite() || !c.is_finite() {
        return None;
    }

    let (coeffs, err) = snap_if_valid([a, b, c], tolerance, |k| {
        max_error(samples, |x| k[0] * x * x + k[1] * x + k[2])
    });
    if err <= tolerance {
        Some(NumericFormula {
            family: NumericFamily::Quadratic,
            expression: format_quadratic_expr(coeffs[0], coeffs[1], coeffs[2]),
            coefficients: coeffs.to_vec(),
            max_abs_error: err,
            sample_count: samples.len(),
        })
    } else {
        None
    }
}

fn linear_ols(samples: &[(f64, f64)]) -> Option<(f64, f64)> {
    let n = samples.len() as f64;
    let mx = samples.iter().map(|(x, _)| *x).sum::<f64>() / n;
    let my = samples.iter().map(|(_, y)| *y).sum::<f64>() / n;

    let mut sxx = 0.0;
    let mut sxy = 0.0;
    for &(x, y) in samples {
        let dx = x - mx;
        sxx += dx * dx;
        sxy += dx * (y - my);
    }
    if sxx <= 1e-12 {
        return None;
    }
    let a = sxy / sxx;
    let b = my - a * mx;
    if a.is_finite() && b.is_finite() {
        Some((a, b))
    } else {
        None
    }
}

fn solve_3x3(mut a: [[f64; 3]; 3], mut b: [f64; 3]) -> Option<[f64; 3]> {
    for col in 0..3 {
        // Partial pivoting
        let mut pivot_row = col;
        let mut pivot_abs = a[col][col].abs();
        for (row, row_vals) in a.iter().enumerate().skip(col + 1) {
            let cand = row_vals[col].abs();
            if cand > pivot_abs {
                pivot_abs = cand;
                pivot_row = row;
            }
        }
        if pivot_abs <= 1e-12 || !pivot_abs.is_finite() {
            return None;
        }
        if pivot_row != col {
            a.swap(col, pivot_row);
            b.swap(col, pivot_row);
        }

        let pivot = a[col][col];
        for row in (col + 1)..3 {
            let factor = a[row][col] / pivot;
            a[row][col] = 0.0;
            for k in (col + 1)..3 {
                a[row][k] -= factor * a[col][k];
            }
            b[row] -= factor * b[col];
        }
    }

    let mut x = [0.0; 3];
    for i in (0..3).rev() {
        let mut sum = b[i];
        for j in (i + 1)..3 {
            sum -= a[i][j] * x[j];
        }
        x[i] = sum / a[i][i];
        if !x[i].is_finite() {
            return None;
        }
    }
    Some(x)
}

fn max_error(samples: &[(f64, f64)], eval: impl Fn(f64) -> f64) -> f64 {
    let mut worst = 0.0_f64;
    for &(x, y) in samples {
        let pred = eval(x);
        if !pred.is_finite() {
            return f64::INFINITY;
        }
        let err = (pred - y).abs();
        if err > worst {
            worst = err;
        }
    }
    worst
}

/// Snaps floating-point artifacts within `1e-9` of an integer (or zero) if doing so preserves
/// `max_abs_error <= tolerance`, returning the chosen coefficients and their error.
fn snap_if_valid<const N: usize>(
    raw: [f64; N],
    tolerance: f64,
    eval_error: impl Fn(&[f64; N]) -> f64,
) -> ([f64; N], f64) {
    let mut snapped = raw;
    let mut changed = false;
    for v in &mut snapped {
        let rounded = v.round();
        if (*v - rounded).abs() <= 1e-9 {
            let target = if rounded == 0.0 { 0.0 } else { rounded };
            if target != *v {
                *v = target;
                changed = true;
            }
        }
    }
    let snapped_err = eval_error(&snapped);
    if snapped_err <= tolerance || !changed {
        (snapped, snapped_err)
    } else {
        let raw_err = eval_error(&raw);
        (raw, raw_err)
    }
}

fn format_number(v: f64) -> String {
    let normalized = if v.abs() <= 1e-12 { 0.0 } else { v };
    if (normalized - normalized.round()).abs() <= 1e-9 && normalized.abs() < 1e15 {
        format!("{}", normalized.round() as i64)
    } else {
        let s = format!("{normalized:.6}");
        let trimmed = s.trim_end_matches('0').trim_end_matches('.');
        if trimmed == "-0" {
            "0".to_owned()
        } else {
            trimmed.to_owned()
        }
    }
}

fn format_linear_expr(a: f64, b: f64) -> String {
    let a_str = format_number(a);
    if b.abs() <= 1e-9 {
        format!("y = {a_str}*x")
    } else if b > 0.0 {
        format!("y = {a_str}*x + {}", format_number(b))
    } else {
        format!("y = {a_str}*x - {}", format_number(-b))
    }
}

fn format_quadratic_expr(a: f64, b: f64, c: f64) -> String {
    let mut out = format!("y = {}*x^2", format_number(a));
    if b.abs() > 1e-9 {
        if b > 0.0 {
            out.push_str(&format!(" + {}*x", format_number(b)));
        } else {
            out.push_str(&format!(" - {}*x", format_number(-b)));
        }
    }
    if c.abs() > 1e-9 {
        if c > 0.0 {
            out.push_str(&format!(" + {}", format_number(c)));
        } else {
            out.push_str(&format!(" - {}", format_number(-c)));
        }
    }
    out
}

/// Symbolic string and cryptographic transformation families.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StringTransformKind {
    Identity,
    AffixWrap { prefix: String, suffix: String },
    Lowercase,
    Uppercase,
    Base64Standard,
    Base64UrlNoPad,
    Sha256Hex,
    Sha256HexAffix { prefix: String, suffix: String },
}

/// Recovered exact string/cryptographic transform verified on 100% of observed pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringTransform {
    pub kind: StringTransformKind,
    pub expression: String,
    pub sample_count: usize,
}

impl StringTransform {
    /// Applies the recovered transformation deterministically to `input`.
    pub fn apply(&self, input: &str) -> String {
        match &self.kind {
            StringTransformKind::Identity => input.to_owned(),
            StringTransformKind::AffixWrap { prefix, suffix } => {
                format!("{prefix}{input}{suffix}")
            }
            StringTransformKind::Lowercase => input.to_lowercase(),
            StringTransformKind::Uppercase => input.to_uppercase(),
            StringTransformKind::Base64Standard => BASE64_STANDARD.encode(input.as_bytes()),
            StringTransformKind::Base64UrlNoPad => URL_SAFE_NO_PAD.encode(input.as_bytes()),
            StringTransformKind::Sha256Hex => sha256_hex(input.as_bytes()),
            StringTransformKind::Sha256HexAffix { prefix, suffix } => {
                format!("{prefix}{}{suffix}", sha256_hex(input.as_bytes()))
            }
        }
    }
}

/// Tests deterministic string and cryptographic transforms in Occam's-razor order against
/// 100% of observed `(source, derived)` pairs, returning the simplest exact rule or `None`.
pub fn infer_string_transform(samples: &[(String, String)]) -> Option<StringTransform> {
    if samples.is_empty() {
        return None;
    }
    let borrowed: Vec<(&str, &str)> = samples
        .iter()
        .map(|(s, d)| (s.as_str(), d.as_str()))
        .collect();
    infer_string_transform_slices(&borrowed)
}

fn infer_string_transform_slices(samples: &[(&str, &str)]) -> Option<StringTransform> {
    if samples.is_empty() {
        return None;
    }
    let sample_count = samples.len();

    if samples.iter().all(|(src, dst)| dst == src) {
        return Some(StringTransform {
            kind: StringTransformKind::Identity,
            expression: "x".to_owned(),
            sample_count,
        });
    }
    if samples.iter().all(|(src, dst)| {
        if src.is_ascii() && dst.is_ascii() {
            src.len() == dst.len()
                && src
                    .bytes()
                    .zip(dst.bytes())
                    .all(|(a, b)| a.to_ascii_lowercase() == b)
        } else {
            *dst == src.to_lowercase()
        }
    }) {
        return Some(StringTransform {
            kind: StringTransformKind::Lowercase,
            expression: "lowercase(x)".to_owned(),
            sample_count,
        });
    }
    if samples.iter().all(|(src, dst)| {
        if src.is_ascii() && dst.is_ascii() {
            src.len() == dst.len()
                && src
                    .bytes()
                    .zip(dst.bytes())
                    .all(|(a, b)| a.to_ascii_uppercase() == b)
        } else {
            *dst == src.to_uppercase()
        }
    }) {
        return Some(StringTransform {
            kind: StringTransformKind::Uppercase,
            expression: "uppercase(x)".to_owned(),
            sample_count,
        });
    }
    if samples.iter().all(|(src, dst)| {
        dst.len() == src.len().div_ceil(3) * 4 && *dst == BASE64_STANDARD.encode(src.as_bytes())
    }) {
        return Some(StringTransform {
            kind: StringTransformKind::Base64Standard,
            expression: "base64(x)".to_owned(),
            sample_count,
        });
    }
    if samples.iter().all(|(src, dst)| {
        dst.len() == (src.len() * 4).div_ceil(3) && *dst == URL_SAFE_NO_PAD.encode(src.as_bytes())
    }) {
        return Some(StringTransform {
            kind: StringTransformKind::Base64UrlNoPad,
            expression: "base64url(x)".to_owned(),
            sample_count,
        });
    }
    if samples.iter().all(|(src, dst)| {
        dst.len() == 64
            && dst
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && dst.as_bytes() == sha256_hex_bytes(src.as_bytes()).as_slice()
    }) {
        return Some(StringTransform {
            kind: StringTransformKind::Sha256Hex,
            expression: "sha256_hex(x)".to_owned(),
            sample_count,
        });
    }

    // AffixWrap: dst == prefix + src + suffix
    if let Some(&(s0, d0)) = samples.first()
        && !s0.is_empty()
        && d0.len() > s0.len()
    {
        for (pos, _) in d0.match_indices(s0) {
            let prefix = &d0[..pos];
            let suffix = &d0[pos + s0.len()..];
            if prefix.is_empty() && suffix.is_empty() {
                continue;
            }
            if samples
                .iter()
                .all(|&(src, dst)| !src.is_empty() && matches_affix(dst, prefix, src, suffix))
            {
                let prefix_owned = prefix.to_owned();
                let suffix_owned = suffix.to_owned();
                let expression = format_affix_expr(&prefix_owned, "x", &suffix_owned);
                return Some(StringTransform {
                    kind: StringTransformKind::AffixWrap {
                        prefix: prefix_owned,
                        suffix: suffix_owned,
                    },
                    expression,
                    sample_count,
                });
            }
        }
    }

    // Sha256HexAffix: dst == prefix + sha256_hex(src) + suffix
    if let Some(&(s0, d0)) = samples.first()
        && d0.len() > 64
    {
        let h0_bytes = sha256_hex_bytes(s0.as_bytes());
        let h0 = std::str::from_utf8(&h0_bytes).unwrap_or("");
        for (pos, _) in d0.match_indices(h0) {
            let prefix = &d0[..pos];
            let suffix = &d0[pos + h0.len()..];
            if prefix.is_empty() && suffix.is_empty() {
                continue;
            }
            if samples.iter().all(|&(src, dst)| {
                dst.len() == prefix.len() + 64 + suffix.len()
                    && dst.starts_with(prefix)
                    && dst.ends_with(suffix)
                    && dst.as_bytes()[prefix.len()..prefix.len() + 64]
                        == sha256_hex_bytes(src.as_bytes())
            }) {
                let prefix_owned = prefix.to_owned();
                let suffix_owned = suffix.to_owned();
                let expression = format_affix_expr(&prefix_owned, "sha256_hex(x)", &suffix_owned);
                return Some(StringTransform {
                    kind: StringTransformKind::Sha256HexAffix {
                        prefix: prefix_owned,
                        suffix: suffix_owned,
                    },
                    expression,
                    sample_count,
                });
            }
        }
    }

    None
}

fn matches_affix(dst: &str, prefix: &str, middle: &str, suffix: &str) -> bool {
    dst.len() == prefix.len() + middle.len() + suffix.len()
        && dst.starts_with(prefix)
        && dst.ends_with(suffix)
        && &dst[prefix.len()..prefix.len() + middle.len()] == middle
}

fn format_affix_expr(prefix: &str, core: &str, suffix: &str) -> String {
    match (prefix.is_empty(), suffix.is_empty()) {
        (true, true) => core.to_owned(),
        (false, true) => format!("{prefix:?} + {core}"),
        (true, false) => format!("{core} + {suffix:?}"),
        (false, false) => format!("{prefix:?} + {core} + {suffix:?}"),
    }
}

fn sha256_hex_bytes(data: &[u8]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = [0u8; 64];
    for (i, b) in digest.into_iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let bytes = sha256_hex_bytes(data);
    String::from_utf8(bytes.to_vec()).unwrap_or_default()
}

/// Concrete rule payload recovered by Tier 2 symbolic regression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule_kind", rename_all = "snake_case")]
pub enum RecoveredRuleKind {
    Numeric(NumericFormula),
    StringTransform(StringTransform),
}

/// Concrete symbolic rule recovered across captured [`WireExchange`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveredRule {
    pub tier: ResolutionTier,
    pub source: String,
    pub target: String,
    pub expression: String,
    pub rule: RecoveredRuleKind,
    pub sample_count: usize,
}

const DEFAULT_NUMERIC_TOLERANCE: f64 = 1e-6;

/// Scans sequential [`WireExchange`]s to recover:
/// 1. Numeric progressions across query parameters and numeric request headers within each
///    `(method, path)` route (e.g. `query:page` -> `query:offset`, `query:attempt` ->
///    `request.header:x-retry-delay-ms`).
/// 2. String & cryptographic derivations across response headers/cookies/JSON fields -> next
///    request headers/cookies, as well as same-exchange cookie -> header derivations.
pub fn recover_exchange_rules(exchanges: &[WireExchange]) -> Vec<RecoveredRule> {
    let mut rules = Vec::new();
    recover_numeric_exchange_rules(exchanges, &mut rules);
    recover_string_exchange_rules(exchanges, &mut rules);
    rules
}

fn recover_numeric_exchange_rules(exchanges: &[WireExchange], out: &mut Vec<RecoveredRule>) {
    // Group numeric observations by (METHOD, path) so unrelated routes are not conflated.
    let mut by_route: BTreeMap<(String, String), Vec<BTreeMap<String, f64>>> = BTreeMap::new();

    for ex in exchanges {
        let has_query = ex.request.url.as_bytes().contains(&b'?');
        let mut numeric_fields = BTreeMap::new();
        let mut parsed_path: Option<String> = None;

        if has_query {
            let (path, query_pairs) = parse_path_and_query(&ex.request.url);
            parsed_path = Some(path);
            for (k, v) in query_pairs {
                if let Ok(num) = v.trim().parse::<f64>()
                    && num.is_finite()
                {
                    numeric_fields.insert(format!("query:{k}"), num);
                }
            }
        }
        for hdr in &ex.request.headers {
            if is_ignored_numeric_header_ci(&hdr.name) {
                continue;
            }
            if let Ok(num) = hdr.value.trim().parse::<f64>()
                && num.is_finite()
            {
                numeric_fields.insert(
                    format!("request.header:{}", hdr.name.to_ascii_lowercase()),
                    num,
                );
            }
        }
        if numeric_fields.len() >= 2 {
            let path = parsed_path.unwrap_or_else(|| parse_path_only(&ex.request.url));
            by_route
                .entry((ex.request.method.to_ascii_uppercase(), path))
                .or_default()
                .push(numeric_fields);
        }
    }

    if by_route.is_empty() {
        return;
    }

    for records in by_route.values() {
        if records.len() < 2 {
            continue;
        }
        let mut emitted_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut all_keys: BTreeSet<&str> = BTreeSet::new();
        for rec in records {
            for k in rec.keys() {
                all_keys.insert(k.as_str());
            }
        }
        let keys: Vec<&str> = all_keys.into_iter().collect();

        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                let k_a = keys[i];
                let k_b = keys[j];
                let (src_key, dst_key) = choose_numeric_direction(k_a, k_b);
                if emitted_pairs.contains(&(src_key, dst_key)) {
                    continue;
                }

                let samples: Vec<(f64, f64)> = records
                    .iter()
                    .filter_map(|rec| Some((*rec.get(src_key)?, *rec.get(dst_key)?)))
                    .collect();

                if samples.len() < 2
                    || !has_variance(samples.iter().map(|(x, _)| *x))
                    || !has_variance(samples.iter().map(|(_, y)| *y))
                {
                    continue;
                }

                if let Some(formula) = infer_numeric_formula(&samples, DEFAULT_NUMERIC_TOLERANCE) {
                    emitted_pairs.insert((src_key, dst_key));
                    out.push(RecoveredRule {
                        tier: ResolutionTier::SymbolicRegression,
                        source: src_key.to_owned(),
                        target: dst_key.to_owned(),
                        expression: formula.expression.clone(),
                        sample_count: formula.sample_count,
                        rule: RecoveredRuleKind::Numeric(formula),
                    });
                }
            }
        }
    }
}

fn choose_numeric_direction<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    let pa = driver_priority(a);
    let pb = driver_priority(b);
    if pa < pb {
        (a, b)
    } else if pb < pa {
        (b, a)
    } else if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

fn driver_priority(key: &str) -> u8 {
    let leaf = key.rsplit(':').next().unwrap_or(key).to_ascii_lowercase();
    if matches!(
        leaf.as_str(),
        "page" | "page_num" | "pagenum" | "attempt" | "retry" | "x-attempt" | "x-retry-attempt" | "step" | "index" | "n"
    ) {
        0
    } else if matches!(
        leaf.as_str(),
        "offset" | "skip" | "delay" | "delay_ms" | "backoff" | "backoff_ms" | "x-delay-ms" | "x-backoff-ms" | "window"
    ) {
        2
    } else {
        1
    }
}

fn has_variance(mut iter: impl Iterator<Item = f64>) -> bool {
    let Some(first) = iter.next() else {
        return false;
    };
    iter.any(|v| (v - first).abs() > 1e-12)
}

#[inline]
fn is_ignored_numeric_header_ci(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("dnt"),
        14 => name.eq_ignore_ascii_case("content-length"),
        25 => name.eq_ignore_ascii_case("upgrade-insecure-requests"),
        _ => false,
    }
}

fn parse_path_only(raw_url: &str) -> String {
    let parsed = url::Url::parse(raw_url)
        .or_else(|_| url::Url::parse(&format!("http://localhost{}", ensure_leading_slash(raw_url))));
    match parsed {
        Ok(u) => u.path().to_owned(),
        Err(_) => raw_url.to_owned(),
    }
}

fn parse_path_and_query(raw_url: &str) -> (String, Vec<(String, String)>) {
    let parsed = url::Url::parse(raw_url)
        .or_else(|_| url::Url::parse(&format!("http://localhost{}", ensure_leading_slash(raw_url))));
    match parsed {
        Ok(u) => {
            let path = u.path().to_owned();
            let pairs = u
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            (path, pairs)
        }
        Err(_) => (raw_url.to_owned(), Vec::new()),
    }
}

fn ensure_leading_slash(s: &str) -> String {
    if s.starts_with('/') {
        s.to_owned()
    } else {
        format!("/{s}")
    }
}

fn recover_string_exchange_rules(exchanges: &[WireExchange], out: &mut Vec<RecoveredRule>) {
    let mut transition_samples: BTreeMap<(String, String), Vec<(&str, &str)>> = BTreeMap::new();

    // 1. Sequential response -> next request derivations.
    for pair in exchanges.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        let targets = extract_request_strings(next);
        if targets.is_empty() {
            continue;
        }
        let sources = extract_response_strings(prev);
        if sources.is_empty() {
            continue;
        }
        for (src_key, src_val) in &sources {
            if src_val.is_empty() {
                continue;
            }
            for (dst_key, dst_val) in &targets {
                if dst_val.is_empty() {
                    continue;
                }
                transition_samples
                    .entry((src_key.clone(), dst_key.clone()))
                    .or_default()
                    .push((*src_val, *dst_val));
            }
        }
    }

    // 2. Same-exchange cookie -> header derivations (e.g. double-submit CSRF cookie -> header).
    for ex in exchanges {
        let cookies = extract_request_cookies(ex);
        if cookies.is_empty() {
            continue;
        }
        let headers = extract_request_headers(ex);
        if headers.is_empty() {
            continue;
        }
        for (src_key, src_val) in &cookies {
            if src_val.is_empty() {
                continue;
            }
            for (dst_key, dst_val) in &headers {
                if dst_val.is_empty() {
                    continue;
                }
                transition_samples
                    .entry((src_key.clone(), dst_key.clone()))
                    .or_default()
                    .push((*src_val, *dst_val));
            }
        }
    }

    for ((src_key, dst_key), samples) in transition_samples {
        // Guard single-sample coincidences: require at least 4 characters on the source value
        // when only one transition was observed.
        if samples.len() == 1
            && samples
                .first()
                .is_some_and(|(src, _)| src.len() < 4)
        {
            continue;
        }
        if let Some(transform) = infer_string_transform_slices(&samples) {
            out.push(RecoveredRule {
                tier: ResolutionTier::SymbolicRegression,
                source: src_key,
                target: dst_key,
                expression: transform.expression.clone(),
                sample_count: transform.sample_count,
                rule: RecoveredRuleKind::StringTransform(transform),
            });
        }
    }
}

fn extract_response_strings(ex: &WireExchange) -> BTreeMap<String, &str> {
    let mut out = BTreeMap::new();
    for hdr in &ex.response.headers {
        if hdr.name.eq_ignore_ascii_case("set-cookie") {
            if let Some(kv) = hdr.value.split(';').next()
                && let Some((ck, cv)) = kv.split_once('=')
            {
                let ck_trim = ck.trim();
                let cv_trim = cv.trim();
                if !ck_trim.is_empty() && !cv_trim.is_empty() {
                    out.insert(format!("response.cookie:{ck_trim}"), cv_trim);
                }
            }
        } else if !is_ignored_string_header_ci(&hdr.name) {
            out.insert(
                format!("response.header:{}", hdr.name.to_ascii_lowercase()),
                hdr.value.as_str(),
            );
        }
    }

    if let WireBody::Json { value, .. } = &ex.response.body {
        let mut path_buf = String::from("response.json:");
        collect_json_strings(value, &mut path_buf, 0, &mut out);
    }
    out
}

fn collect_json_strings<'a>(
    value: &'a serde_json::Value,
    path_buf: &mut String,
    depth: usize,
    out: &mut BTreeMap<String, &'a str>,
) {
    if depth > 2 {
        return;
    }
    if let serde_json::Value::Object(map) = value {
        let base_len = path_buf.len();
        for (k, v) in map {
            path_buf.push('/');
            path_buf.push_str(k);
            match v {
                serde_json::Value::String(s) if !s.is_empty() => {
                    out.insert(path_buf.clone(), s.as_str());
                }
                serde_json::Value::Object(_) => {
                    collect_json_strings(v, path_buf, depth + 1, out);
                }
                _ => {}
            }
            path_buf.truncate(base_len);
        }
    }
}

fn extract_request_strings(ex: &WireExchange) -> BTreeMap<String, &str> {
    let mut out = extract_request_headers(ex);
    let cookies = extract_request_cookies(ex);
    if !cookies.is_empty() {
        out.extend(cookies);
    }
    out
}

fn extract_request_headers(ex: &WireExchange) -> BTreeMap<String, &str> {
    let mut out = BTreeMap::new();
    for hdr in &ex.request.headers {
        if hdr.name.eq_ignore_ascii_case("cookie") || is_ignored_string_header_ci(&hdr.name) {
            continue;
        }
        out.insert(
            format!("request.header:{}", hdr.name.to_ascii_lowercase()),
            hdr.value.as_str(),
        );
    }
    out
}

fn extract_request_cookies(ex: &WireExchange) -> BTreeMap<String, &str> {
    let mut out = BTreeMap::new();
    for hdr in &ex.request.headers {
        if hdr.name.eq_ignore_ascii_case("cookie") {
            for part in hdr.value.split(';') {
                if let Some((ck, cv)) = part.split_once('=') {
                    let ck_trim = ck.trim();
                    let cv_trim = cv.trim();
                    if !ck_trim.is_empty() && !cv_trim.is_empty() {
                        out.insert(format!("request.cookie:{ck_trim}"), cv_trim);
                    }
                }
            }
        }
    }
    out
}

#[inline]
fn is_ignored_string_header_ci(name: &str) -> bool {
    match name.len() {
        4 => name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("date")
            || name.eq_ignore_ascii_case("vary"),
        6 => name.eq_ignore_ascii_case("accept") || name.eq_ignore_ascii_case("server"),
        10 => name.eq_ignore_ascii_case("user-agent") || name.eq_ignore_ascii_case("connection"),
        12 => name.eq_ignore_ascii_case("content-type"),
        13 => name.eq_ignore_ascii_case("cache-control"),
        14 => name.eq_ignore_ascii_case("content-length"),
        15 => name.eq_ignore_ascii_case("accept-encoding")
            || name.eq_ignore_ascii_case("accept-language"),
        17 => name.eq_ignore_ascii_case("transfer-encoding"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{ContentEncoding, OrderedHeader, TransportProtocol, WireRequest, WireResponse};

    fn make_exchange(
        id: &str,
        method: &str,
        url: &str,
        req_headers: Vec<(&str, &str)>,
        resp_headers: Vec<(&str, &str)>,
        resp_body: WireBody,
    ) -> WireExchange {
        WireExchange {
            id: id.to_owned(),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: method.to_owned(),
                url: url.to_owned(),
                protocol: TransportProtocol::Http11,
                headers: req_headers
                    .into_iter()
                    .map(|(k, v)| OrderedHeader::new(k, v))
                    .collect(),
                content_encoding: ContentEncoding::Identity,
                body: WireBody::Empty,
            },
            response: WireResponse {
                status: 200,
                protocol: TransportProtocol::Http11,
                headers: resp_headers
                    .into_iter()
                    .map(|(k, v)| OrderedHeader::new(k, v))
                    .collect(),
                content_encoding: ContentEncoding::Identity,
                body: resp_body,
                stream_frames: Vec::new(),
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        }
    }

    #[test]
    fn numeric_constant_formula() {
        let samples = vec![(1.0, 25.0), (2.0, 25.0), (3.0, 25.0), (10.0, 25.0)];
        let f = infer_numeric_formula(&samples, 1e-6).expect("constant should fit");
        assert_eq!(f.family, NumericFamily::Constant);
        assert_eq!(f.coefficients, vec![25.0]);
        assert_eq!(f.expression, "y = 25");
        assert_eq!(f.sample_count, 4);
        assert!(f.max_abs_error <= 1e-6);
        assert!((f.eval(99.0) - 25.0).abs() <= 1e-9);
    }

    #[test]
    fn numeric_linear_pagination_formula() {
        // offset = 20 * page - 20
        let samples = vec![(1.0, 0.0), (2.0, 20.0), (3.0, 40.0), (4.0, 60.0)];
        let f = infer_numeric_formula(&samples, 1e-6).expect("linear should fit");
        assert_eq!(f.family, NumericFamily::Linear);
        assert_eq!(f.coefficients, vec![20.0, -20.0]);
        assert_eq!(f.expression, "y = 20*x - 20");
        assert!((f.eval(5.0) - 80.0).abs() <= 1e-9);
    }

    #[test]
    fn numeric_exponential_backoff_formula() {
        // delay = 1000 * 2^attempt
        let samples = vec![
            (0.0, 1000.0),
            (1.0, 2000.0),
            (2.0, 4000.0),
            (3.0, 8000.0),
            (4.0, 16000.0),
        ];
        let f = infer_numeric_formula(&samples, 1e-6).expect("exponential should fit");
        assert_eq!(f.family, NumericFamily::Exponential);
        assert_eq!(f.coefficients, vec![1000.0, 2.0]);
        assert_eq!(f.expression, "y = 1000 * 2^x");
        assert!((f.eval(5.0) - 32000.0).abs() <= 1e-6);
    }

    #[test]
    fn numeric_quadratic_formula() {
        // y = 3*x^2 + 2*x - 1
        let samples = vec![
            (0.0, -1.0),
            (1.0, 4.0),
            (2.0, 15.0),
            (3.0, 32.0),
            (4.0, 55.0),
        ];
        let f = infer_numeric_formula(&samples, 1e-6).expect("quadratic should fit");
        assert_eq!(f.family, NumericFamily::Quadratic);
        assert_eq!(f.coefficients, vec![3.0, 2.0, -1.0]);
        assert_eq!(f.expression, "y = 3*x^2 + 2*x - 1");
        assert!((f.eval(5.0) - 84.0).abs() <= 1e-6);
    }

    #[test]
    fn numeric_noisy_unexplainable_returns_none() {
        // Oscillating / noisy data that fits none of Constant, Linear, Exponential, Quadratic.
        let samples = vec![
            (0.0, 10.0),
            (1.0, 100.0),
            (2.0, -50.0),
            (3.0, 200.0),
            (4.0, 5.0),
        ];
        assert!(infer_numeric_formula(&samples, 1e-3).is_none());
        assert!(infer_numeric_formula(&[], 1e-6).is_none());
        assert!(infer_numeric_formula(&[(1.0, f64::NAN)], 1e-6).is_none());
    }

    #[test]
    fn string_identity_and_case_transforms() {
        let id_samples = vec![
            ("tok_a".to_owned(), "tok_a".to_owned()),
            ("tok_b".to_owned(), "tok_b".to_owned()),
        ];
        let id = infer_string_transform(&id_samples).expect("identity should match");
        assert_eq!(id.kind, StringTransformKind::Identity);
        assert_eq!(id.apply("tok_c"), "tok_c");

        let lower_samples = vec![
            ("AbC123".to_owned(), "abc123".to_owned()),
            ("XyZ".to_owned(), "xyz".to_owned()),
        ];
        let lo = infer_string_transform(&lower_samples).expect("lowercase should match");
        assert_eq!(lo.kind, StringTransformKind::Lowercase);
        assert_eq!(lo.apply("HeLLo"), "hello");

        let upper_samples = vec![
            ("AbC123".to_owned(), "ABC123".to_owned()),
            ("xyz".to_owned(), "XYZ".to_owned()),
        ];
        let up = infer_string_transform(&upper_samples).expect("uppercase should match");
        assert_eq!(up.kind, StringTransformKind::Uppercase);
        assert_eq!(up.apply("HeLLo"), "HELLO");
    }

    #[test]
    fn string_bearer_affix_wrap_transform() {
        let samples = vec![
            ("abc123".to_owned(), "Bearer abc123".to_owned()),
            ("xyz789".to_owned(), "Bearer xyz789".to_owned()),
        ];
        let t = infer_string_transform(&samples).expect("bearer wrap should match");
        assert_eq!(
            t.kind,
            StringTransformKind::AffixWrap {
                prefix: "Bearer ".to_owned(),
                suffix: String::new(),
            }
        );
        assert_eq!(t.apply("new_tok"), "Bearer new_tok");
    }

    #[test]
    fn string_base64_and_base64url_transforms() {
        let b64_samples = vec![
            ("user:pass".to_owned(), BASE64_STANDARD.encode("user:pass")),
            ("a+b/c?d".to_owned(), BASE64_STANDARD.encode("a+b/c?d")),
        ];
        let t1 = infer_string_transform(&b64_samples).expect("base64 standard should match");
        assert_eq!(t1.kind, StringTransformKind::Base64Standard);
        assert_eq!(t1.apply("hello"), "aGVsbG8=");

        // Choose inputs whose base64url (no pad) differs from standard base64.
        let b64url_samples = vec![
            ("a".to_owned(), URL_SAFE_NO_PAD.encode("a")),
            ("hello!".to_owned(), URL_SAFE_NO_PAD.encode("hello!")),
        ];
        let t2 = infer_string_transform(&b64url_samples).expect("base64url should match");
        assert_eq!(t2.kind, StringTransformKind::Base64UrlNoPad);
        assert_eq!(t2.apply("a"), "YQ");
    }

    #[test]
    fn string_sha256_hex_and_affix_transforms() {
        let h1 = sha256_hex(b"secret-1");
        let h2 = sha256_hex(b"secret-2");
        let samples = vec![
            ("secret-1".to_owned(), h1.clone()),
            ("secret-2".to_owned(), h2.clone()),
        ];
        let t = infer_string_transform(&samples).expect("sha256_hex should match");
        assert_eq!(t.kind, StringTransformKind::Sha256Hex);
        assert_eq!(t.apply("secret-1"), h1);

        let affix_samples = vec![
            ("secret-1".to_owned(), format!("sha256={h1}")),
            ("secret-2".to_owned(), format!("sha256={h2}")),
        ];
        let ta = infer_string_transform(&affix_samples).expect("sha256_hex affix should match");
        assert_eq!(
            ta.kind,
            StringTransformKind::Sha256HexAffix {
                prefix: "sha256=".to_owned(),
                suffix: String::new(),
            }
        );
        assert_eq!(ta.apply("secret-2"), format!("sha256={h2}"));
    }

    #[test]
    fn string_unexplainable_returns_none() {
        let samples = vec![
            ("alpha".to_owned(), "completely-unrelated-1".to_owned()),
            ("beta".to_owned(), "random-opaque-value-2".to_owned()),
        ];
        assert!(infer_string_transform(&samples).is_none());
        assert!(infer_string_transform(&[]).is_none());
    }

    #[test]
    fn recover_exchange_rules_finds_pagination_and_token_transforms() {
        let ex1 = make_exchange(
            "ex1",
            "GET",
            "https://api.example.com/items?page=1&offset=0",
            vec![("Cookie", "csrf=tok_csrf_111"), ("X-CSRF-Token", "tok_csrf_111")],
            vec![("Set-Cookie", "session_tok=sess_alpha_1; Path=/; HttpOnly")],
            WireBody::Json {
                value: serde_json::json!({ "access_token": "jwt_token_one" }),
                raw: None,
            },
        );
        let ex2 = make_exchange(
            "ex2",
            "GET",
            "https://api.example.com/items?page=2&offset=20",
            vec![
                ("Authorization", "Bearer jwt_token_one"),
                ("X-Session-Sig", &sha256_hex(b"sess_alpha_1")),
                ("Cookie", "csrf=tok_csrf_222"),
                ("X-CSRF-Token", "tok_csrf_222"),
            ],
            vec![("Set-Cookie", "session_tok=sess_alpha_2; Path=/; HttpOnly")],
            WireBody::Json {
                value: serde_json::json!({ "access_token": "jwt_token_two" }),
                raw: None,
            },
        );
        let ex3 = make_exchange(
            "ex3",
            "GET",
            "https://api.example.com/items?page=3&offset=40",
            vec![
                ("Authorization", "Bearer jwt_token_two"),
                ("X-Session-Sig", &sha256_hex(b"sess_alpha_2")),
                ("Cookie", "csrf=tok_csrf_333"),
                ("X-CSRF-Token", "tok_csrf_333"),
            ],
            vec![],
            WireBody::Empty,
        );

        let rules = recover_exchange_rules(&[ex1, ex2, ex3]);
        assert!(rules.iter().all(|r| r.tier == ResolutionTier::SymbolicRegression));

        // 1. Numeric pagination rule: query:page -> query:offset (y = 20*x - 20)
        let page_rule = rules
            .iter()
            .find(|r| r.source == "query:page" && r.target == "query:offset")
            .expect("should recover page -> offset rule");
        assert_eq!(page_rule.expression, "y = 20*x - 20");

        // 2. JSON response token -> next request Authorization Bearer wrap
        let auth_rule = rules
            .iter()
            .find(|r| {
                r.source == "response.json:/access_token"
                    && r.target == "request.header:authorization"
            })
            .expect("should recover access_token -> Authorization Bearer rule");
        assert_eq!(
            auth_rule.rule,
            RecoveredRuleKind::StringTransform(StringTransform {
                kind: StringTransformKind::AffixWrap {
                    prefix: "Bearer ".to_owned(),
                    suffix: String::new(),
                },
                expression: "\"Bearer \" + x".to_owned(),
                sample_count: 2,
            })
        );

        // 3. Set-Cookie -> next request SHA-256 header
        let sig_rule = rules
            .iter()
            .find(|r| {
                r.source == "response.cookie:session_tok"
                    && r.target == "request.header:x-session-sig"
            })
            .expect("should recover session_tok -> x-session-sig SHA-256 rule");
        assert_eq!(
            sig_rule.rule,
            RecoveredRuleKind::StringTransform(StringTransform {
                kind: StringTransformKind::Sha256Hex,
                expression: "sha256_hex(x)".to_owned(),
                sample_count: 2,
            })
        );

        // 4. Same-exchange double-submit CSRF cookie -> header
        let csrf_rule = rules
            .iter()
            .find(|r| {
                r.source == "request.cookie:csrf" && r.target == "request.header:x-csrf-token"
            })
            .expect("should recover csrf cookie -> x-csrf-token identity rule");
        assert_eq!(csrf_rule.expression, "x");
    }

    #[test]
    fn symbolic_regressions_constant_overflow_neg_zero_and_per_route_pairs() {
        // 15a. fit_constant does not overflow near f64::MAX.
        let big = 1.0e308_f64;
        let f = fit_constant(&[(1.0, big), (2.0, big)], 1e-6).expect("constant fit should succeed");
        assert!(f.coefficients[0].is_finite());

        // 15b. format_number normalizes tiny negative numbers that round to -0.000000 -> "0".
        assert_eq!(format_number(-1e-7), "0");

        // 15c. emitted_pairs is scoped per-route so two routes with the same keys both emit rules.
        let a1 = make_exchange("a1", "GET", "https://api.example.com/route-a?x=1&y=2", vec![], vec![], WireBody::Empty);
        let a2 = make_exchange("a2", "GET", "https://api.example.com/route-a?x=2&y=4", vec![], vec![], WireBody::Empty);
        let b1 = make_exchange("b1", "GET", "https://api.example.com/route-b?x=1&y=3", vec![], vec![], WireBody::Empty);
        let b2 = make_exchange("b2", "GET", "https://api.example.com/route-b?x=2&y=6", vec![], vec![], WireBody::Empty);
        let rules = recover_exchange_rules(&[a1, a2, b1, b2]);
        let xy_rules: Vec<_> = rules
            .iter()
            .filter(|r| r.source == "query:x" && r.target == "query:y")
            .collect();
        assert_eq!(xy_rules.len(), 2, "expected one rule per route: {xy_rules:?}");
    }
}
