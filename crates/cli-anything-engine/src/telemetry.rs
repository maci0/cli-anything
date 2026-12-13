use cli_anything_wire::scan_for_unredacted_secrets;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Environment variable governing strict opt-in telemetry.
///
/// Zero telemetry is collected or emitted unless `CLI_ANYTHING_TELEMETRY` is explicitly
/// set to `"1"` or `"true"`.
pub const TELEMETRY_ENV_VAR: &str = "CLI_ANYTHING_TELEMETRY";

/// Default OpenTelemetry service name for `cli-anything`.
pub const DEFAULT_SERVICE_NAME: &str = "cli-anything";

/// Configuration for strict opt-in OTLP/Prometheus telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub service_name: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
        }
    }
}

impl TelemetryConfig {
    /// Builds a [`TelemetryConfig`] by reading ONLY `CLI_ANYTHING_TELEMETRY`.
    ///
    /// Returns `enabled = false` by default (zero telemetry). Only `"1"` or `"true"`
    /// (case-insensitive, trimmed) enables telemetry collection.
    pub fn from_env() -> Self {
        let raw = std::env::var(TELEMETRY_ENV_VAR).ok();
        Self::from_env_value(raw.as_deref())
    }

    /// Deterministic parser for the `CLI_ANYTHING_TELEMETRY` environment variable value.
    pub fn from_env_value(raw: Option<&str>) -> Self {
        let enabled = raw.is_some_and(|val| {
            let normalized = val.trim().to_ascii_lowercase();
            normalized == "1" || normalized == "true"
        });
        Self {
            enabled,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
        }
    }
}

/// Single recorded metric sample with secret-scrubbed label values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    pub name: String,
    pub kind: String,
    pub value: f64,
    pub labels: Vec<(String, String)>,
}

/// In-memory opt-in telemetry collector supporting Prometheus text exposition and
/// OTLP/HTTP JSON export.
#[derive(Debug, Clone)]
pub struct TelemetryCollector {
    config: TelemetryConfig,
    samples: Vec<MetricSample>,
}

impl TelemetryCollector {
    /// Creates a new collector with the given [`TelemetryConfig`].
    pub fn new(config: TelemetryConfig) -> Self {
        Self {
            config,
            samples: Vec::new(),
        }
    }

    /// Creates a new collector configured from `CLI_ANYTHING_TELEMETRY`.
    pub fn from_env() -> Self {
        Self::new(TelemetryConfig::from_env())
    }

    /// Returns whether telemetry collection is enabled.
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns the active [`TelemetryConfig`].
    pub fn config(&self) -> &TelemetryConfig {
        &self.config
    }

    /// Returns all recorded samples (always empty when telemetry is disabled).
    pub fn samples(&self) -> &[MetricSample] {
        &self.samples
    }

    /// Records a counter metric sample.
    ///
    /// - Strictly a no-op when `!self.config.enabled` (zero telemetry by default).
    /// - Automatically scrubs any secret patterns in label values via
    ///   [`cli_anything_wire::scan_for_unredacted_secrets`].
    pub fn record_counter(&mut self, name: &str, value: f64, labels: Vec<(String, String)>) {
        if !self.config.enabled {
            return;
        }
        let scrubbed_labels = labels
            .into_iter()
            .map(|(k, v)| {
                let scrubbed_val = scrub_label_value(&k, &v);
                (k, scrubbed_val)
            })
            .collect();
        self.samples.push(MetricSample {
            name: name.to_string(),
            kind: "counter".to_string(),
            value,
            labels: scrubbed_labels,
        });
    }

    /// Renders all recorded samples in standard Prometheus text exposition format
    /// (`# TYPE <metric> <kind>`).
    ///
    /// Returns an empty string when telemetry is disabled or no samples have been recorded.
    pub fn export_prometheus(&self) -> String {
        if !self.config.enabled || self.samples.is_empty() {
            return String::new();
        }

        let mut out = String::new();
        let mut emitted_types = BTreeSet::new();

        for sample in &self.samples {
            let metric_name = sanitize_prometheus_name(&sample.name);
            if emitted_types.insert(metric_name.clone()) {
                let _ = writeln!(out, "# TYPE {metric_name} {}", sample.kind);
            }
            if sample.labels.is_empty() {
                let _ = writeln!(out, "{metric_name} {}", sample.value);
            } else {
                let formatted_labels: Vec<String> = sample
                    .labels
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "{}=\"{}\"",
                            sanitize_prometheus_label_key(k),
                            escape_prometheus_label_value(v)
                        )
                    })
                    .collect();
                let _ = writeln!(
                    out,
                    "{metric_name}{{{}}} {}",
                    formatted_labels.join(","),
                    sample.value
                );
            }
        }

        out
    }

    /// Exports all recorded samples in standard OTLP/HTTP JSON format
    /// (`{"resourceMetrics": [...]}`).
    ///
    /// Returns `{"resourceMetrics": []}` when telemetry is disabled.
    pub fn export_otlp_json(&self) -> Value {
        if !self.config.enabled {
            return json!({ "resourceMetrics": [] });
        }

        let metrics: Vec<Value> = self
            .samples
            .iter()
            .map(|sample| {
                let attributes: Vec<Value> = sample
                    .labels
                    .iter()
                    .map(|(k, v)| {
                        json!({
                            "key": k,
                            "value": { "stringValue": v }
                        })
                    })
                    .collect();
                json!({
                    "name": sample.name,
                    "sum": {
                        "aggregationTemporality": 2,
                        "isMonotonic": true,
                        "dataPoints": [
                            {
                                "asDouble": sample.value,
                                "attributes": attributes
                            }
                        ]
                    }
                })
            })
            .collect();

        json!({
            "resourceMetrics": [
                {
                    "resource": {
                        "attributes": [
                            {
                                "key": "service.name",
                                "value": { "stringValue": self.config.service_name }
                            }
                        ]
                    },
                    "scopeMetrics": [
                        {
                            "scope": {
                                "name": "cli-anything-engine",
                                "version": env!("CARGO_PKG_VERSION")
                            },
                            "metrics": metrics
                        }
                    ]
                }
            ]
        })
    }
}

fn scrub_label_value(key: &str, value: &str) -> String {
    if !scan_for_unredacted_secrets(value).is_empty() {
        return "[REDACTED]".to_string();
    }
    let combined = format!("{key}: {value}");
    if !scan_for_unredacted_secrets(&combined).is_empty() {
        return "[REDACTED]".to_string();
    }
    value.to_string()
}

fn sanitize_prometheus_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (idx, ch) in name.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || ch == '_' || ch == ':';
        if idx == 0 && ch.is_ascii_digit() {
            out.push('_');
            out.push(ch);
        } else if ok {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "cli_anything_metric".to_string()
    } else {
        out
    }
}

fn sanitize_prometheus_label_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for (idx, ch) in key.chars().enumerate() {
        let ok = ch.is_ascii_alphanumeric() || ch == '_';
        if idx == 0 && ch.is_ascii_digit() {
            out.push('_');
            out.push(ch);
        } else if ok {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "label".to_string()
    } else {
        out
    }
}

fn escape_prometheus_label_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_disabled_by_default_and_is_strict_noop() {
        let cfg = TelemetryConfig::from_env_value(None);
        assert!(!cfg.enabled);
        assert_eq!(cfg.service_name, "cli-anything");

        assert!(!TelemetryConfig::from_env_value(Some("")).enabled);
        assert!(!TelemetryConfig::from_env_value(Some("0")).enabled);
        assert!(!TelemetryConfig::from_env_value(Some("false")).enabled);
        assert!(TelemetryConfig::from_env_value(Some("1")).enabled);
        assert!(TelemetryConfig::from_env_value(Some("true")).enabled);
        assert!(TelemetryConfig::from_env_value(Some(" TRUE ")).enabled);

        let mut collector = TelemetryCollector::new(cfg);
        collector.record_counter(
            "cli_anything_runs_total",
            1.0,
            vec![("command".to_string(), "gate".to_string())],
        );
        assert!(collector.samples().is_empty());
        assert!(collector.export_prometheus().is_empty());
        assert_eq!(
            collector.export_otlp_json(),
            json!({ "resourceMetrics": [] })
        );
    }

    #[test]
    fn telemetry_enabled_scrubs_secrets_and_exports_prometheus_and_otlp() {
        let cfg = TelemetryConfig {
            enabled: true,
            service_name: "cli-anything-test".to_string(),
        };
        let mut collector = TelemetryCollector::new(cfg);

        // Build synthetic secret dynamically so source scanners never flag a raw literal.
        let synthetic_aws_key = format!("{}{}", "AKIA", "1234567890ABCDEF");
        let synthetic_bearer = format!(
            "{} {}",
            "Bearer", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"
        );

        collector.record_counter(
            "cli_anything_gate_runs_total",
            3.0,
            vec![
                ("command".to_string(), "gate".to_string()),
                ("aws_key".to_string(), synthetic_aws_key.clone()),
                ("auth".to_string(), synthetic_bearer.clone()),
            ],
        );

        assert_eq!(collector.samples().len(), 1);
        let sample = &collector.samples()[0];
        assert_eq!(sample.labels[0], ("command".to_string(), "gate".to_string()));
        assert_eq!(
            sample.labels[1],
            ("aws_key".to_string(), "[REDACTED]".to_string())
        );
        assert_eq!(
            sample.labels[2],
            ("auth".to_string(), "[REDACTED]".to_string())
        );

        let prom = collector.export_prometheus();
        assert!(prom.contains("# TYPE cli_anything_gate_runs_total counter"));
        assert!(prom.contains(
            "cli_anything_gate_runs_total{command=\"gate\",aws_key=\"[REDACTED]\",auth=\"[REDACTED]\"} 3"
        ));
        assert!(!prom.contains(&synthetic_aws_key));
        assert!(!prom.contains(&synthetic_bearer));

        let otlp = collector.export_otlp_json();
        let rm = otlp["resourceMetrics"].as_array().unwrap();
        assert_eq!(rm.len(), 1);
        assert_eq!(
            rm[0]["resource"]["attributes"][0]["value"]["stringValue"],
            "cli-anything-test"
        );
        let metrics = rm[0]["scopeMetrics"][0]["metrics"].as_array().unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0]["name"], "cli_anything_gate_runs_total");
        assert_eq!(metrics[0]["sum"]["dataPoints"][0]["asDouble"], 3.0);
        let otlp_str = otlp.to_string();
        assert!(!otlp_str.contains(&synthetic_aws_key));
        assert!(!otlp_str.contains(&synthetic_bearer));
    }
}
