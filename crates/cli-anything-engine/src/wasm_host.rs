use cli_anything_evidence::{ErrorKind, ToolError};
use serde::{Deserialize, Serialize};

/// Resource limits for sandboxed WASM plugin execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecConfig {
    /// Maximum deterministic fuel budget before trapping with `ErrorKind::PolicyDenied`.
    pub fuel_limit: u64,
    /// Maximum linear memory allocation in bytes (default: 256 MiB).
    pub max_memory_bytes: usize,
}

impl Default for WasmExecConfig {
    fn default() -> Self {
        Self {
            fuel_limit: 1_000_000,
            max_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Deterministic execution result returned by [`execute_wasm_i32_fn`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecResult {
    pub result: i32,
    pub fuel_consumed: u64,
}

/// Executes a sandboxed WASM `(i32) -> i32` export with zero ambient WASI/host imports,
/// deterministic fuel metering, and a hard linear memory cap.
#[cfg(feature = "wasm-plugins")]
pub fn execute_wasm_i32_fn(
    wasm_bytes: &[u8],
    export_name: &str,
    arg: i32,
    cfg: &WasmExecConfig,
) -> Result<WasmExecResult, ToolError> {
    use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "invalid WASM module: missing \\0asm magic header",
        ));
    }

    let mut engine_cfg = Config::default();
    engine_cfg.consume_fuel(true);
    let engine = Engine::new(&engine_cfg);

    let module = Module::new(&engine, wasm_bytes).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("failed to compile WASM module: {e}"),
        )
    })?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(cfg.max_memory_bytes)
        .instances(1)
        .memories(1)
        .tables(1)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|lim| lim);
    store.set_fuel(cfg.fuel_limit).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to configure WASM fuel limit: {e}"),
        )
    })?;

    // Strict sandbox: empty Linker grants ZERO ambient WASI or host imports.
    let linker = <Linker<StoreLimits>>::new(&engine);
    let pre = linker.instantiate(&mut store, &module).map_err(|e| {
        classify_wasm_error("WASM module instantiation failed", &e, &store)
    })?;
    let instance = pre.start(&mut store).map_err(|e| {
        classify_wasm_error("WASM module start failed", &e, &store)
    })?;

    let func = instance
        .get_typed_func::<i32, i32>(&store, export_name)
        .map_err(|e| {
            ToolError::new(
                ErrorKind::NotFound,
                format!("WASM export '{export_name}(i32) -> i32' not found: {e}"),
            )
        })?;

    let result = func.call(&mut store, arg).map_err(|e| {
        classify_wasm_error(
            &format!("WASM execution of '{export_name}' trapped"),
            &e,
            &store,
        )
    })?;

    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let fuel_consumed = cfg.fuel_limit.saturating_sub(remaining_fuel);

    Ok(WasmExecResult {
        result,
        fuel_consumed,
    })
}

#[cfg(feature = "wasm-plugins")]
fn classify_wasm_error(
    context: &str,
    err: &wasmi::Error,
    store: &wasmi::Store<wasmi::StoreLimits>,
) -> ToolError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let fuel_exhausted = store.get_fuel().ok() == Some(0)
        || lower.contains("fuel")
        || lower.contains("out of fuel");
    let memory_limited = lower.contains("memory")
        || lower.contains("limit")
        || lower.contains("grow")
        || lower.contains("resource");

    if fuel_exhausted || memory_limited {
        ToolError::new(
            ErrorKind::PolicyDenied,
            format!("{context}: sandbox resource limit exceeded ({msg})"),
        )
        .with_hint("Increase WasmExecConfig fuel_limit/max_memory_bytes or fix unbounded plugin execution")
    } else {
        ToolError::new(ErrorKind::PolicyDenied, format!("{context}: {msg}"))
    }
}

/// Stub returned when `cli-anything-engine` is built without `--features wasm-plugins`.
#[cfg(not(feature = "wasm-plugins"))]
pub fn execute_wasm_i32_fn(
    _wasm_bytes: &[u8],
    _export_name: &str,
    _arg: i32,
    _cfg: &WasmExecConfig,
) -> Result<WasmExecResult, ToolError> {
    Err(ToolError::new(
        ErrorKind::Usage,
        "WASM plugin execution requires building with --features wasm-plugins",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_exec_config_defaults_are_bounded() {
        let cfg = WasmExecConfig::default();
        assert_eq!(cfg.fuel_limit, 1_000_000);
        assert_eq!(cfg.max_memory_bytes, 256 * 1024 * 1024);
    }

    #[cfg(not(feature = "wasm-plugins"))]
    #[test]
    fn wasm_exec_without_feature_returns_usage_error() {
        let err = execute_wasm_i32_fn(b"\0asm\x01\0\0\0", "add_one", 41, &WasmExecConfig::default())
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Usage);
        assert!(err.message.contains("--features wasm-plugins"));
    }

    #[cfg(feature = "wasm-plugins")]
    #[test]
    fn wasm_exec_runs_add_one_and_traps_infinite_loop_with_policy_denied() {
        // Minimal valid WASM module exporting `add_one(i32) -> i32`:
        //   (module
        //     (func (export "add_one") (param i32) (result i32)
        //       local.get 0
        //       i32.const 1
        //       i32.add))
        const ADD_ONE_WASM: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
            // Type section (1): 1 type: (i32) -> i32
            0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
            // Function section (3): 1 func of type 0
            0x03, 0x02, 0x01, 0x00,
            // Export section (7): 1 export "add_one" -> func 0
            0x07, 0x0b, 0x01, 0x07, b'a', b'd', b'd', b'_', b'o', b'n', b'e', 0x00, 0x00,
            // Code section (10): 1 body: local.get 0; i32.const 1; i32.add; end
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b,
        ];

        let res = execute_wasm_i32_fn(ADD_ONE_WASM, "add_one", 41, &WasmExecConfig::default())
            .unwrap();
        assert_eq!(res.result, 42);
        assert!(res.fuel_consumed > 0);

        // Minimal valid WASM module exporting `spin(i32) -> i32` containing an infinite loop:
        //   (module
        //     (func (export "spin") (param i32) (result i32)
        //       (loop (br 0))
        //       unreachable))
        const INFINITE_LOOP_WASM: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
            // Type section (1): 1 type: (i32) -> i32
            0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
            // Function section (3): 1 func of type 0
            0x03, 0x02, 0x01, 0x00,
            // Export section (7): 1 export "spin" -> func 0
            0x07, 0x08, 0x01, 0x04, b's', b'p', b'i', b'n', 0x00, 0x00,
            // Code section (10): 1 body: loop (empty) br 0 end unreachable end
            0x0a, 0x0a, 0x01, 0x08, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x00, 0x0b,
        ];

        let bounded = WasmExecConfig {
            fuel_limit: 500,
            max_memory_bytes: 1024 * 1024,
        };
        let err = execute_wasm_i32_fn(INFINITE_LOOP_WASM, "spin", 0, &bounded).unwrap_err();
        assert_eq!(err.kind, ErrorKind::PolicyDenied);
        assert!(
            err.message.to_ascii_lowercase().contains("fuel")
                || err.message.to_ascii_lowercase().contains("limit"),
            "unexpected error message: {}",
            err.message
        );

        // Invalid magic header is rejected with ErrorKind::Usage.
        let bad = execute_wasm_i32_fn(b"not-wasm-at-all", "add_one", 1, &bounded).unwrap_err();
        assert_eq!(bad.kind, ErrorKind::Usage);
    }
}
