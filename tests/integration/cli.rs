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

/// `vector --config <config_path>` with piped output.
fn vector_command(config_path: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("vector").unwrap();
    cmd.arg("--config")
        .arg(config_path)
        .env("VECTOR_DATA_DIR", create_directory())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd
}

/// `vector --config <config>` with piped output.
fn vector_with_config(config: &str) -> Command {
    vector_command(&create_file(config))
}

/// Bytes collected from a stream as they are written.
type Collected = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;

/// Reads `source` to its end into `collected`, as it is written.
fn collect_into(mut source: impl std::io::Read, collected: &Collected) {
    let mut buf = [0; 4096];
    loop {
        match source.read(&mut buf) {
            Ok(0) => return,
            Ok(read) => collected.lock().unwrap().extend_from_slice(&buf[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Spawns a thread that reads `source` to its end into the returned buffer.
#[cfg(unix)]
fn collect(
    source: impl std::io::Read + Send + 'static,
) -> (Collected, std::thread::JoinHandle<()>) {
    let collected = Collected::default();
    let reader = std::thread::spawn({
        let collected = std::sync::Arc::clone(&collected);
        move || collect_into(source, &collected)
    });
    (collected, reader)
}

/// Blocks until `collected` contains `line`; fails after 30 seconds, saying where (`what`) the
/// line was expected.
fn wait_for(collected: &Collected, line: &str, what: &str) {
    use std::{
        thread::sleep,
        time::{Duration, Instant},
    };

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = String::from_utf8_lossy(&collected.lock().unwrap()).into_owned();
        if text.contains(line) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{line:?} not {what} within 30s:\n{text}"
        );
        sleep(Duration::from_millis(50));
    }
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
/// Nothing goes to stdout. That the console comes back once the source stops is covered by
/// `disable_console_logs_console_returns_when_reload_removes_source`.
#[cfg(unix)]
#[test]
fn disable_console_logs_mutes_while_running() {
    // Run both cases at once so the test waits for startup only once.
    let running: Vec<_> = [false, true]
        .into_iter()
        .map(|disable| {
            let (vector, _) = RunningVector::start(&console_logs_config(disable, ""));
            (disable, vector)
        })
        .collect();
    for (disable, vector) in &running {
        // Startup ends on the console with the notice (the source then mutes it) or, without the
        // option, with "Vector has started.".
        vector.wait_for_console(if *disable {
            NOTICE
        } else {
            "Vector has started."
        });
        vector.signal(nix::sys::signal::Signal::SIGTERM);
    }

    for (disable, vector) in running {
        let exited = vector.finish();
        let stderr = exited.console;
        let case = format!("disable_console_logs = {disable}: {stderr}");

        assert!(exited.status.success(), "{case}");
        assert_eq!(stderr.contains(NOTICE), disable, "{case}");
        assert_eq!(stderr.contains("Signal received."), !disable, "{case}");
        assert_eq!(stderr.contains("Vector has stopped."), !disable, "{case}");
        assert_no_log_lines(exited.stdout);
    }
}

/// Collects what an internal-logs `socket` sink delivers, as it is written. Holds a TCP listener
/// and reads each sink connection on its own thread.
struct ShippedLogs {
    address: std::net::SocketAddr,
    received: Collected,
}

impl ShippedLogs {
    fn listen() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let received = Collected::default();
        std::thread::spawn({
            let received = std::sync::Arc::clone(&received);
            move || {
                for connection in listener.incoming() {
                    let received = std::sync::Arc::clone(&received);
                    std::thread::spawn(move || collect_into(connection.unwrap(), &received));
                }
            }
        });
        Self { address, received }
    }

    /// Blocks until `line` has been shipped; fails after 30 seconds. Also the way to assert that a
    /// line was shipped once Vector has exited, since its last connection may still be being read.
    fn wait_for(&self, line: &str) {
        wait_for(&self.received, line, "shipped by internal_logs");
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

    for logged in CRASH_LOGS.into_iter().chain(["Vector has stopped."]) {
        collector.wait_for(logged);
    }
    drop(held);
}

/// Vector running with its console (stderr) collected as it is written, so a test can wait for a
/// log line before signalling the process. A signal sent on a fixed sleep instead can arrive
/// before Vector installs its handlers, and then kills it, on a loaded machine.
#[cfg(unix)]
struct RunningVector {
    child: std::process::Child,
    console: Collected,
    stdout: Collected,
    readers: Vec<std::thread::JoinHandle<()>>,
}

/// What a finished Vector left behind.
#[cfg(unix)]
struct Exited {
    status: std::process::ExitStatus,
    console: String,
    stdout: Vec<u8>,
}

#[cfg(unix)]
impl RunningVector {
    /// `vector --config <config>`; also returns the config's path.
    fn start(config: &str) -> (Self, std::path::PathBuf) {
        let config_path = create_file(config);
        let mut child = vector_command(&config_path).spawn().unwrap();
        let (console, console_reader) = collect(child.stderr.take().unwrap());
        let (stdout, stdout_reader) = collect(child.stdout.take().unwrap());
        let vector = Self {
            child,
            console,
            stdout,
            readers: vec![console_reader, stdout_reader],
        };
        (vector, config_path)
    }

    /// Blocks until the console shows `line`, so Vector is past the point that logs it; fails
    /// after 30 seconds.
    fn wait_for_console(&self, line: &str) {
        wait_for(&self.console, line, "on the console");
    }

    fn signal(&self, signal: nix::sys::signal::Signal) {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(self.child.id() as i32), signal).unwrap();
    }

    /// Waits for Vector to exit.
    fn finish(mut self) -> Exited {
        let status = self.child.wait().unwrap();
        for reader in self.readers.drain(..) {
            reader.join().unwrap();
        }
        Exited {
            status,
            console: String::from_utf8_lossy(&self.console.lock().unwrap()).into_owned(),
            stdout: self.stdout.lock().unwrap().clone(),
        }
    }
}

#[cfg(unix)]
impl Drop for RunningVector {
    /// Kills Vector if a test fails before `finish`, so it does not outlive the test.
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// Starts Vector on `initial` with `disable_console_logs` and, once its `internal_logs` source
/// has logged the mute notice (so Vector is running and its signal handlers are installed),
/// rewrites the config to `reloaded` and sends `SIGHUP`.
#[cfg(unix)]
fn start_then_reload(initial: &str, reloaded: &str) -> RunningVector {
    let (vector, config_path) = RunningVector::start(initial);
    vector.wait_for_console(NOTICE);
    overwrite_file(config_path, reloaded);
    vector.signal(nix::sys::signal::Signal::SIGHUP);
    vector
}

/// A component that crashes while Vector is running (here added by a reload) is muted on the
/// console like every other log, and `internal_logs` ships its error and the crash line.
#[cfg(unix)]
#[test]
fn disable_console_logs_ships_crash_after_reload() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let collector = ShippedLogs::listen();
    let vector = start_then_reload(
        &crash_config(&collector, None),
        &crash_config(&collector, Some(held.local_addr().unwrap())),
    );

    // The crash shuts Vector down.
    let stderr = vector.finish().console;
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

    for logged in ["Vector has reloaded."]
        .into_iter()
        .chain(CRASH_LOGS)
        .chain(["Vector has stopped."])
    {
        collector.wait_for(logged);
    }
    drop(held);
}

/// Logged at the start of a reload, while the old topology (and its `internal_logs` source) is
/// still running.
#[cfg(unix)]
const RELOAD_START: &str = "Reloading running topology with new configuration.";

/// When a reload removes the `internal_logs` source the console comes back: what is logged while
/// the source still runs (the start of the reload) is shipped and muted, and what is logged after
/// it stops (the end of the reload, shutdown) is on the console again.
#[cfg(unix)]
#[test]
fn disable_console_logs_console_returns_when_reload_removes_source() {
    let collector = ShippedLogs::listen();
    let vector = start_then_reload(&crash_config(&collector, None), DEMO_TO_BLACKHOLE);
    // Logged once the reload is done, after the source stopped: it must reach the console.
    vector.wait_for_console("Vector has reloaded.");
    // The removed sink is not waited for by the reload, so make sure it has shipped before
    // shutting down.
    collector.wait_for(RELOAD_START);
    vector.signal(nix::sys::signal::Signal::SIGTERM);

    let exited = vector.finish();
    let stderr = exited.console;
    assert!(exited.status.success(), "{stderr}");
    assert!(
        stderr.contains(NOTICE),
        "the console must be muted: {stderr}"
    );
    assert!(
        !stderr.contains(RELOAD_START),
        "{RELOAD_START:?} is logged while the source runs, so must stay off the console: {stderr}"
    );
    for logged in ["Vector has reloaded.", "Vector has stopped."] {
        assert!(
            stderr.contains(logged),
            "{logged:?} is logged after the source stopped, so must be on the console: {stderr}"
        );
    }
}

/// A reload that fails leaves the `internal_logs` source running, so its errors are muted on the
/// console and must be shipped, like every other log while muted.
#[cfg(unix)]
#[test]
fn disable_console_logs_ships_failed_reload_errors() {
    const RELOAD_ERRORS: [&str; 2] = [
        "Configuration error.",
        "Failed to load config files, reload aborted.",
    ];

    let collector = ShippedLogs::listen();
    let config = crash_config(&collector, None);
    // The sink's input does not exist.
    let broken = format!(
        r#"{config}
[sinks.broken]
    inputs = ["missing"]
    type = "blackhole"
"#
    );
    let vector = start_then_reload(&config, &broken);
    // The failed reload is muted, so wait for its last error to be shipped instead.
    collector.wait_for(RELOAD_ERRORS[1]);
    vector.signal(nix::sys::signal::Signal::SIGTERM);

    let exited = vector.finish();
    let stderr = exited.console;
    assert!(exited.status.success(), "{stderr}");
    assert!(
        stderr.contains(NOTICE),
        "the console must be muted: {stderr}"
    );
    for logged in RELOAD_ERRORS {
        assert!(
            !stderr.contains(logged),
            "{logged:?} must stay off the muted console: {stderr}"
        );
    }

    for logged in RELOAD_ERRORS.into_iter().chain(["Vector has stopped."]) {
        collector.wait_for(logged);
    }
}
