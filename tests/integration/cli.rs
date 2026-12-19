use std::collections::HashSet;
use std::{fs::read_dir, process::Command};

use assert_cmd::prelude::*;

use crate::{create_directory, create_file, overwrite_file};

const FAILING_HEALTHCHECK: &str = r#"
data_dir = "${VECTOR_DATA_DIR}"

[sources.in]
    type = "demo_logs"
    lines = ["log"]
    format = "shuffle"

[sinks.out]
    inputs = ["in"]
    type = "socket"
    address = "192.168.0.0:62178"
    encoding.codec = "json" # required
    mode = "tcp"
"#;

/// Returns `stdout` of `vector arguments`
fn run_command(arguments: Vec<&str>) -> Vec<u8> {
    let mut cmd = Command::cargo_bin("vector").unwrap();
    for arg in arguments {
        cmd.arg(arg);
    }

    let output = cmd.output().expect("Failed to execute process");

    output.stdout
}

fn assert_no_log_lines(output: Vec<u8>) {
    let output = String::from_utf8(output).expect("Vector output isn't a valid utf8 string");

    // Assert there are no lines with keywords
    let keywords = ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"];
    for line in output.lines() {
        let present = keywords.iter().any(|word| line.contains(word));
        assert!(!present, "Log detected in output line: {:?}", line);
    }
}

fn source_config(source: &str) -> String {
    format!(
        r#"
data_dir = "${{VECTOR_DATA_DIR}}"

[sources.in]
{}

[sinks.out]
    inputs = ["in"]
    type = "blackhole"
"#,
        source
    )
}

#[test]
fn clean_list() {
    assert_no_log_lines(run_command(vec!["list"]));
}

#[test]
fn clean_generate() {
    assert_no_log_lines(run_command(vec!["generate", "stdin//console"]));
}

#[test]
fn validate_cleanup() {
    // Create component directories with some file.
    let dir = create_directory();
    let mut path = dir.clone();
    path.push("tmp");
    path.set_extension("data");
    overwrite_file(path.clone(), "");

    // Config with some components that write to file system.
    let config = create_file(
        source_config(
            r#"
    type = "file"
    include = ["./*.log_dummy"]"#,
        )
        .as_str(),
    );

    // Run vector
    let mut cmd = Command::cargo_bin("vector").unwrap();
    cmd.arg("validate")
        .arg(config)
        .env("VECTOR_DATA_DIR", dir.clone());

    let output = cmd.output().expect("Failed to execute process");
    println!(
        "{}",
        String::from_utf8(output.stdout.clone()).expect("Vector output isn't a valid utf8 string")
    );

    assert_no_log_lines(output.stdout);
    assert_eq!(output.status.code(), Some(0));

    // Assert that data folder didn't change
    assert_eq!(
        HashSet::from([path]),
        read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<HashSet<_>>()
    );
}

#[test]
fn validate_failing_healthcheck() {
    assert_eq!(validate(FAILING_HEALTHCHECK), exitcode::CONFIG);
}

#[test]
fn validate_ignore_healthcheck() {
    assert_eq!(
        validate(&format!(
            r#"
        healthchecks.enabled = false
        {}
        "#,
            FAILING_HEALTHCHECK
        )),
        exitcode::OK
    );
}

const DEMO_TO_BLACKHOLE: &str = r#"
data_dir = "${VECTOR_DATA_DIR}"

[sources.in]
    type = "demo_logs"
    format = "shuffle"
    lines = ["log"]

[sinks.out]
    inputs = ["in"]
    type = "blackhole"
"#;

#[test]
fn validate_fails_on_invalid_ops_limits_env_override() {
    let (code, output) = validate_with_env(
        DEMO_TO_BLACKHOLE,
        &[("VECTOR_OPS_LIMITS_MAX_FRAME_LENGTH_BYTES", "abc")],
    );
    assert_eq!(code, exitcode::CONFIG, "{output}");
    assert!(
        output.contains("VECTOR_OPS_LIMITS_MAX_FRAME_LENGTH_BYTES") && output.contains("abc"),
        "the error must name the variable and value: {output}"
    );
}

#[test]
fn validate_succeeds_with_valid_ops_limits_env_overrides() {
    let (code, output) = validate_with_env(
        DEMO_TO_BLACKHOLE,
        &[
            ("VECTOR_OPS_LIMITS_MAX_DECOMPRESSED_SIZE_BYTES", "4194304"),
            ("VECTOR_OPS_LIMITS_MAX_FRAME_LENGTH_BYTES", "4194304"),
            ("VECTOR_OPS_LIMITS_ACK_WRITE_TIMEOUT_SECS", "60"),
        ],
    );
    assert_eq!(code, exitcode::OK, "{output}");
}

#[test]
fn validate_clamps_component_raise_to_env_global() {
    let config = format!(
        r#"
        {DEMO_TO_BLACKHOLE}
        [sources.in.ops_limits.framing]
            max_frame_length_bytes = 5000000
        "#
    );
    let (code, output) = validate_with_env(
        &config,
        &[("VECTOR_OPS_LIMITS_MAX_FRAME_LENGTH_BYTES", "4194304")],
    );
    assert_eq!(code, exitcode::OK, "{output}");
    assert!(
        output.contains("above the global limit of 4194304"),
        "the env value must be the global the raise is clamped to: {output}"
    );
}

/// Runs `vector validate` with the given environment; returns the exit code and combined output.
fn validate_with_env(config: &str, env: &[(&str, &str)]) -> (i32, String) {
    let dir = create_directory();
    let config = create_file(config);

    let mut cmd = Command::cargo_bin("vector").unwrap();
    cmd.arg("validate").arg(config).env("VECTOR_DATA_DIR", dir);
    for name in [
        "VECTOR_OPS_LIMITS_MAX_DECOMPRESSED_SIZE_BYTES",
        "VECTOR_OPS_LIMITS_MAX_FRAME_LENGTH_BYTES",
        "VECTOR_OPS_LIMITS_ACK_WRITE_TIMEOUT_SECS",
    ] {
        cmd.env_remove(name);
    }
    cmd.envs(env.iter().copied());

    let output = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap(), text)
}

fn validate(config: &str) -> i32 {
    let dir = create_directory();

    // Config with some components that write to file system.
    let config = create_file(config);

    // Run vector
    let mut cmd = Command::cargo_bin("vector").unwrap();
    cmd.arg("validate").arg(config).env("VECTOR_DATA_DIR", dir);

    let output = cmd.output().unwrap();
    println!(
        "{}",
        String::from_utf8(output.stdout).expect("Vector output isn't a valid utf8 string")
    );
    output.status.code().unwrap()
}

/// `demo_logs` and an `internal_logs` source with `disable_console_logs`, both to `blackhole`;
/// `extra` is appended (more TOML).
fn console_logs_config(disable_console_logs: bool, extra: &str) -> String {
    format!(
        r#"
data_dir = "${{VECTOR_DATA_DIR}}"

[sources.in]
    type = "demo_logs"
    format = "shuffle"
    lines = ["log"]

[sources.internal]
    type = "internal_logs"
    disable_console_logs = {disable_console_logs}

[sinks.out]
    inputs = ["in", "internal"]
    type = "blackhole"
{extra}
"#
    )
}

/// `vector --config <config>` with piped output.
fn vector_with_config(config: &str) -> Command {
    let mut cmd = Command::cargo_bin("vector").unwrap();
    cmd.arg("--config")
        .arg(create_file(config))
        .env("VECTOR_DATA_DIR", create_directory())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd
}

const NOTICE: &str = "Console logging disabled while the `internal_logs` source is running.";

/// The console is only muted while the `internal_logs` source runs, so an error that stops
/// Vector before the topology starts (which `internal_logs` never receives) still shows.
#[test]
fn disable_console_logs_keeps_startup_errors_on_console() {
    // The sink's input does not exist.
    let config = console_logs_config(
        true,
        r#"
[sinks.broken]
    inputs = ["missing"]
    type = "blackhole"
"#,
    );
    let output = vector_with_config(&config).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(exitcode::CONFIG), "{stderr}");
    assert!(stderr.contains("Configuration error."), "{stderr}");
    assert!(
        !stderr.contains(NOTICE),
        "the topology never started, so nothing may be muted: {stderr}"
    );
}

/// While the `internal_logs` source runs the console is quiet after the WARN notice ("Signal
/// received." and "Vector has stopped." are logged then). Without the option nothing is muted.
/// Nothing goes to stdout. That the console comes back once the source stops is covered by the
/// `internal_logs` unit tests.
#[cfg(unix)]
#[test]
fn disable_console_logs_mutes_while_running() {
    use nix::{
        sys::signal::{kill, Signal},
        unistd::Pid,
    };
    use std::{thread::sleep, time::Duration};

    // Run both cases at once so the test waits for startup only once.
    let children: Vec<_> = [false, true]
        .into_iter()
        .map(|disable| {
            let child = vector_with_config(&console_logs_config(disable, ""))
                .spawn()
                .unwrap();
            (disable, child)
        })
        .collect();
    sleep(Duration::from_secs(2));
    for (_, child) in &children {
        kill(Pid::from_raw(child.id() as i32), Signal::SIGTERM).unwrap();
    }

    for (disable, child) in children {
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let case = format!("disable_console_logs = {disable}: {stderr}");

        assert!(output.status.success(), "{case}");
        assert_eq!(stderr.contains(NOTICE), disable, "{case}");
        assert_eq!(stderr.contains("Signal received."), !disable, "{case}");
        assert_eq!(stderr.contains("Vector has stopped."), !disable, "{case}");
        assert_no_log_lines(output.stdout);
    }
}

/// Collects what an internal-logs `socket` sink delivers. Holds a TCP listener and passes back
/// what each sink connection sent once the sink closes it.
struct ShippedLogs {
    address: std::net::SocketAddr,
    received: std::sync::mpsc::Receiver<String>,
}

impl ShippedLogs {
    fn listen() -> Self {
        use std::io::Read;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                let mut text = String::new();
                if connection.unwrap().read_to_string(&mut text).is_ok() {
                    let _ = tx.send(text);
                }
            }
        });
        Self { address, received }
    }

    /// Everything shipped, once Vector has exited.
    fn after_exit(self) -> String {
        let mut shipped = String::new();
        while let Ok(text) = self
            .received
            .recv_timeout(std::time::Duration::from_secs(2))
        {
            shipped.push_str(&text);
        }
        shipped
    }
}

/// An `internal_logs` source with `disable_console_logs`, shipped to `collector`, plus a TCP
/// `socket` source on `crash_address` if given: the test holds that port, so the source crashes
/// as soon as it starts.
fn crash_config(collector: &ShippedLogs, crash_address: Option<std::net::SocketAddr>) -> String {
    let crashing = crash_address
        .map(|address| {
            format!(
                r#"
[sources.crashing]
    type = "socket"
    mode = "tcp"
    address = "{address}"

[sinks.crashing_out]
    inputs = ["crashing"]
    type = "blackhole"
"#
            )
        })
        .unwrap_or_default();
    format!(
        r#"
data_dir = "${{VECTOR_DATA_DIR}}"

[sources.internal]
    type = "internal_logs"
    disable_console_logs = true

[sinks.internal_out]
    inputs = ["internal"]
    type = "socket"
    mode = "tcp"
    address = "{}"
    encoding.codec = "json"
    healthcheck.enabled = false
{crashing}"#,
        collector.address
    )
}

/// A component that crashes while the console is muted: its error and the crash line reach only
/// `internal_logs`, which must ship them.
const CRASH_LOGS: [&str; 2] = [
    "Error binding socket.",
    "An error occurred that Vector couldn't handle",
];

/// With the default `drain_timeout`, the `internal_logs` source still sends what is queued once
/// shutdown begins. A component that crashes right after startup triggers shutdown before the
/// source has caught up, so without the drain its error can be lost: muted on the console and
/// never shipped.
#[test]
fn default_drain_timeout_ships_crash_reason_from_right_after_startup() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let collector = ShippedLogs::listen();
    let config = crash_config(&collector, Some(held.local_addr().unwrap()));

    let output = vector_with_config(&config).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(NOTICE),
        "the console must be muted: {stderr}"
    );

    let shipped = collector.after_exit();
    for logged in CRASH_LOGS.into_iter().chain(["Vector has stopped."]) {
        assert!(
            shipped.contains(logged),
            "{logged:?} must be shipped by internal_logs: {shipped}\nconsole: {stderr}"
        );
    }
    drop(held);
}

/// A component that crashes while Vector is running (here added by a reload) is muted on the
/// console like every other log, and `internal_logs` ships its error and the crash line.
#[cfg(unix)]
#[test]
fn disable_console_logs_ships_crash_after_reload() {
    use nix::{
        sys::signal::{kill, Signal},
        unistd::Pid,
    };
    use std::{thread::sleep, time::Duration};

    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let collector = ShippedLogs::listen();
    let config_path = create_file(&crash_config(&collector, None));

    let child = Command::cargo_bin("vector")
        .unwrap()
        .arg("--config")
        .arg(&config_path)
        .env("VECTOR_DATA_DIR", create_directory())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    sleep(Duration::from_secs(2));
    overwrite_file(
        config_path,
        &crash_config(&collector, Some(held.local_addr().unwrap())),
    );
    kill(Pid::from_raw(child.id() as i32), Signal::SIGHUP).unwrap();

    // The crash shuts Vector down.
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(NOTICE),
        "the console must be muted: {stderr}"
    );
    for logged in CRASH_LOGS {
        assert!(
            !stderr.contains(logged),
            "{logged:?} must stay off the muted console: {stderr}"
        );
    }

    let shipped = collector.after_exit();
    for logged in ["Vector has reloaded."]
        .into_iter()
        .chain(CRASH_LOGS)
        .chain(["Vector has stopped."])
    {
        assert!(
            shipped.contains(logged),
            "{logged:?} must be shipped by internal_logs: {shipped}\nconsole: {stderr}"
        );
    }
    drop(held);
}
