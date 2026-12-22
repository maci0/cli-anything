//! Builds a generated CLI and drives username/password login, cookie rotation, nested JSON bodies,
//! and multipart upload against a loopback server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cli_anything_codegen::generate_workspace_artifacts;
use cli_anything_ir::TargetSpec;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

/// MD5 of `hunter2`.
const PASSWORD_MD5: &str = "2ab96390c7dbe3439de74d0c9b0b1767";

struct Request {
    line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_request(stream: &TcpStream) -> Request {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut headers = Vec::new();
    loop {
        let mut raw = String::new();
        reader.read_line(&mut raw).unwrap();
        let Some((k, v)) = raw.trim_end().split_once(':') else {
            break;
        };
        headers.push((k.to_string(), v.trim().to_string()));
    }
    let mut req = Request {
        line: line.trim().to_string(),
        headers,
        body: String::new(),
    };
    let len = req
        .header("content-length")
        .map_or(0, |v| v.parse().unwrap());
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).unwrap();
    req.body = String::from_utf8(body).unwrap();
    req
}

fn respond(mut stream: TcpStream, status: &str, cookies: &[&str], body: &str) {
    let cookies: String = cookies
        .iter()
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .collect();
    let text = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cookies}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(text.as_bytes()).unwrap();
}

fn respond_raw(mut stream: TcpStream, head: &str, body: &[u8]) {
    let text = format!("HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(text.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

fn gzip(text: &str) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(text.as_bytes()).unwrap();
    enc.finish().unwrap()
}

/// Redirect target on another origin, set before the redirect test.
static ELSEWHERE: Mutex<String> = Mutex::new(String::new());

fn serve(listener: TcpListener, seen: Arc<Mutex<Vec<Request>>>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let req = read_request(&stream);
            let line = req.line.clone();
            let cookie = req.header("cookie").unwrap_or_default().to_string();
            let password_ok = req.body.contains(PASSWORD_MD5);
            let accepts_gzip = req.header("accept-encoding") == Some("gzip");
            seen.lock().unwrap().push(req);
            if line.starts_with("GET /api/old ") {
                respond_raw(stream, "301 Moved Permanently\r\nLocation: /api/me", b"");
            } else if line.starts_with("GET /api/away ") {
                let to = ELSEWHERE.lock().unwrap().clone();
                respond_raw(stream, &format!("302 Found\r\nLocation: {to}/api/me"), b"");
            } else if line.starts_with("GET /api/gz ") && accepts_gzip {
                respond_raw(
                    stream,
                    "200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip",
                    &gzip(r#"{"zipped":true}"#),
                );
            } else if line.starts_with("POST /api/login") && password_ok {
                respond(
                    stream,
                    "200 OK",
                    &["sid=first; Path=/; HttpOnly", "theme=dark; Path=/"],
                    r#"{"accessToken":"not-used"}"#,
                );
            } else if cookie.contains("sid=first") {
                respond(
                    stream,
                    "200 OK",
                    &["sid=second; Path=/"],
                    r#"{"ok":true}"#,
                );
            } else if cookie.contains("sid=second") {
                respond(stream, "200 OK", &[], r#"{"ok":true}"#);
            } else {
                respond(stream, "401 Unauthorized", &[], "");
            }
        }
    });
}

fn target() -> TargetSpec {
    serde_json::from_value(json!({
        "schema_version": 1,
        "cli_name": "pwlogin-cli",
        "version": "0.1.0",
        "description": "Password login fixture",
        "kind": "web",
        "policy": "clean-room",
        "base_url": "https://app.example.test",
        "auth": {
            "kind": "password_login",
            "login_path": "/api/login",
            "username_field": "/user/name",
            "password_field": "/passwordMd5",
            "password_md5": true,
            "static_fields": [["/platform", "web"]],
            "bearer": false
        },
        "endpoints": [
            {
                "command_path": "me get",
                "description": "Current user",
                "method": "GET",
                "path_template": "/api/me",
                "effects": "read_only",
                "output_kind": "data",
                "cardinality": "single"
            },
            {"command_path": "old get", "description": "Moved", "method": "GET", "path_template": "/api/old",
             "effects": "read_only", "output_kind": "data", "cardinality": "single"},
            {"command_path": "away get", "description": "Moved elsewhere", "method": "GET", "path_template": "/api/away",
             "effects": "read_only", "output_kind": "data", "cardinality": "single"},
            {"command_path": "gz get", "description": "Compressed", "method": "GET", "path_template": "/api/gz",
             "effects": "read_only", "output_kind": "data", "cardinality": "single"},
            {
                "command_path": "logs create",
                "description": "Add a log",
                "method": "POST",
                "path_template": "/api/logs",
                "effects": "non_idempotent",
                "output_kind": "data",
                "cardinality": "single",
                "media_type": "application/json",
                "params": [
                    {"name": "/data/date", "cli_flag": "--date", "location": "body", "param_type": "json", "required": true},
                    {"name": "/data/sets", "cli_flag": "--sets", "location": "body", "param_type": "array", "required": false, "default": []},
                    {"name": "/data/reps", "cli_flag": "--reps", "location": "body", "param_type": "integer", "required": false},
                    {"name": "/kind", "cli_flag": "--kind", "location": "body", "param_type": "const", "required": false, "default": "manual"},
                    {"name": "mode", "cli_flag": "--mode", "location": "query", "param_type": "string", "required": false, "default": "a b"}
                ]
            },
            {
                "command_path": "photo upload",
                "description": "Upload a photo",
                "method": "POST",
                "path_template": "/api/photo",
                "effects": "non_idempotent",
                "output_kind": "data",
                "cardinality": "single",
                "media_type": "multipart/form-data",
                "params": [
                    {"name": "/attachment", "cli_flag": "--attachment", "location": "body", "param_type": "file", "required": true}
                ]
            },
            {
                "command_path": "password update",
                "description": "Change password",
                "method": "POST",
                "path_template": "/api/password",
                "effects": "non_idempotent",
                "output_kind": "data",
                "cardinality": "single",
                "media_type": "application/json",
                "params": [
                    {"name": "/passwordMd5", "cli_flag": "--password-stdin", "location": "body", "param_type": "secret_md5", "required": true}
                ]
            }
        ]
    }))
    .unwrap()
}

struct Cli {
    bin: PathBuf,
    config: PathBuf,
    base_url: String,
}

impl Cli {
    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(&self.bin)
            .args(args)
            .env("XDG_CONFIG_HOME", &self.config)
            .env("PWLOGIN_CLI_BASE_URL", &self.base_url)
            .env_remove("PWLOGIN_CLI_COOKIE")
            .env_remove("PWLOGIN_CLI_USERNAME")
            .env_remove("PWLOGIN_CLI_PASSWORD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that takes no input may exit before reading.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let out = self.run(args, stdin);
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Stored session files, concatenated, with their modes checked.
    fn store(&self) -> String {
        let dir = self.config.join("pwlogin-cli");
        let mut text = String::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                assert_private(&path);
                text.push_str(&std::fs::read_to_string(&path).unwrap());
            }
        }
        text
    }
}

fn assert_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} is mode {mode:o}", path.display());
    }
}

fn cargo(dir: &Path, target_dir: &Path, args: &[&str]) {
    let out = Command::new("cargo")
        .args(args)
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", target_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn password_login_session_bodies_and_uploads_work_end_to_end() {
    let root = std::env::temp_dir().join(format!("cli_anything_pwlogin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let artifacts = generate_workspace_artifacts(&target(), &root.join("ws")).unwrap();
    let target_dir = std::env::temp_dir().join("cli_anything_codegen_e2e_target");
    cargo(
        &artifacts.cli_dir,
        &target_dir,
        &["clippy", "--all-targets", "--", "-D", "warnings"],
    );
    cargo(&artifacts.cli_dir, &target_dir, &["build"]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    serve(listener, Arc::clone(&seen));
    let last = || seen.lock().unwrap().pop().unwrap();
    let cli = Cli {
        bin: target_dir.join("debug").join("pwlogin-cli"),
        config: root.join("config"),
        base_url,
    };

    // Rejected credentials: auth error, nothing stored.
    let login = ["auth", "login", "--username", "ann", "--password-stdin"];
    let bad = cli.run(&login, "wrong\n");
    assert_eq!(bad.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("login rejected"));
    let anonymous = cli.run(&["me", "get"], "");
    assert_eq!(anonymous.status.code(), Some(3));
    assert!(last().header("cookie").is_none());

    // Accepted credentials: MD5 on the wire, no secret in the output.
    let out = cli.ok(&login, "hunter2\n");
    let sent: Value = serde_json::from_str(&last().body).unwrap();
    assert_eq!(
        sent,
        json!({"platform": "web", "user": {"name": "ann"}, "passwordMd5": PASSWORD_MD5})
    );
    assert!(!out.contains("hunter2") && !out.contains("sid=first"));
    assert!(cli.store().contains("sid=first"));

    // The session is sent, and the rotated cookie replaces the old one.
    cli.ok(&["me", "get"], "");
    let cookie = last().header("cookie").unwrap().to_string();
    assert!(cookie.contains("sid=first") && cookie.contains("theme=dark"));
    let store = cli.store();
    assert!(store.contains("sid=second") && !store.contains("sid=first"));

    // Nested body, defaults, constants, and an encoded query default.
    cli.ok(
        &["logs", "create", "--date", "2026-01-02", "--reps", "8"],
        "",
    );
    let req = last();
    assert!(
        req.line.contains("mode=a%20b") || req.line.contains("mode=a+b"),
        "{}",
        req.line
    );
    assert_eq!(
        serde_json::from_str::<Value>(&req.body).unwrap(),
        json!({"data": {"date": "2026-01-02", "sets": [], "reps": 8}, "kind": "manual"})
    );

    let file = root.join("pic.png");
    std::fs::write(&file, "PNGDATA").unwrap();
    cli.ok(
        &["photo", "upload", "--attachment", file.to_str().unwrap()],
        "",
    );
    let req = last();
    assert!(
        req.header("content-type")
            .unwrap()
            .starts_with("multipart/form-data; boundary=")
    );
    assert!(
        req.body
            .contains("name=\"attachment\"; filename=\"pic.png\"")
            && req.body.contains("PNGDATA")
    );

    // Secrets come from stdin and are redacted in previews.
    cli.ok(&["password", "update", "--password-stdin"], "hunter2\n");
    assert_eq!(
        serde_json::from_str::<Value>(&last().body).unwrap(),
        json!({"passwordMd5": PASSWORD_MD5})
    );
    let preview = cli.ok(
        &["password", "update", "--password-stdin", "--dry-run"],
        "hunter2\n",
    );
    assert!(
        !preview.contains("hunter2") && !preview.contains(PASSWORD_MD5),
        "{preview}"
    );
    assert!(!preview.contains("sid=second"), "{preview}");

    // Redirects are followed, and gzip replies decoded.
    assert!(cli.ok(&["old", "get"], "").contains("\"ok\": true"));
    assert!(last().line.starts_with("GET /api/me "));
    assert!(cli.ok(&["gz", "get", "-o", "json"], "").contains("zipped"));

    // The session goes only to the origin that issued it, also across redirects.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    *ELSEWHERE.lock().unwrap() = format!("http://{}", other.local_addr().unwrap());
    let elsewhere = Cli {
        base_url: format!("http://{}", other.local_addr().unwrap()),
        bin: cli.bin.clone(),
        config: cli.config.clone(),
    };
    let other_seen = Arc::new(Mutex::new(Vec::new()));
    serve(other, Arc::clone(&other_seen));
    assert_eq!(elsewhere.run(&["me", "get"], "").status.code(), Some(3));
    let leaked = other_seen.lock().unwrap().pop().unwrap();
    assert!(leaked.header("cookie").is_none());
    assert_eq!(cli.run(&["away", "get"], "").status.code(), Some(3));
    let redirected = other_seen.lock().unwrap().pop().unwrap();
    assert!(redirected.line.starts_with("GET /api/me "));
    assert!(redirected.header("cookie").is_none(), "cookie leaked across a redirect");

    // TLS is attempted for https origins and a non-TLS peer is a network error.
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let https = Cli {
        base_url: format!("https://{}", plain.local_addr().unwrap()),
        ..elsewhere
    };
    std::thread::spawn(move || {
        let (mut stream, _) = plain.accept().unwrap();
        let mut hello = [0u8; 3];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(hello[..2], [0x16, 0x03], "expected a TLS ClientHello");
        stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").unwrap();
    });
    let tls = https.run(&["me", "get"], "");
    let err: Value = serde_json::from_slice(&tls.stderr).unwrap();
    assert_eq!(err["error"]["kind"], "network", "{err}");

    // --record-har records redacted HAR 1.2 entries (including redirect hops) and appends across calls.
    let har_path = root.join("traffic.har");
    cli.ok(
        &[
            "--record-har",
            har_path.to_str().unwrap(),
            "password",
            "update",
            "--password-stdin",
        ],
        "hunter2\n",
    );
    cli.ok(
        &["--record-har", har_path.to_str().unwrap(), "old", "get"],
        "",
    );
    let har_raw = std::fs::read_to_string(&har_path).unwrap();
    assert!(
        !har_raw.contains("hunter2")
            && !har_raw.contains(PASSWORD_MD5)
            && !har_raw.contains("sid=second"),
        "HAR leaked secret: {har_raw}"
    );
    let har_doc: Value = serde_json::from_str(&har_raw).unwrap();
    assert_eq!(har_doc["log"]["version"], "1.2");
    let entries = har_doc["log"]["entries"].as_array().unwrap();
    // 1 POST /api/password + 2 hops for /api/old -> /api/me
    assert_eq!(entries.len(), 3, "expected 3 HAR entries, got {entries:?}");
    assert_eq!(entries[0]["request"]["method"], "POST");
    assert_eq!(entries[1]["response"]["status"], 301);
    assert_eq!(entries[2]["response"]["status"], 200);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&har_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "HAR file must be 0600");
    }

    cli.ok(&["auth", "logout"], "");
    assert_eq!(cli.run(&["me", "get"], "").status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&root);
}
