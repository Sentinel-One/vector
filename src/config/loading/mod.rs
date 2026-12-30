mod config_builder;
mod loader;
mod secret;
mod source;

use std::{
    collections::HashMap,
    fmt::Debug,
    fs::{File, ReadDir},
    path::{Path, PathBuf},
    sync::Mutex,
};

use config_builder::ConfigBuilderLoader;
use glob::glob;
use loader::process::Process;
pub use loader::*;
pub use secret::*;
pub use source::*;
use toml::value::Table;
use vector_lib::configurable::NamedComponent;

use super::{
    builder::ConfigBuilder, format, validation, Config, ConfigInterpolation, ConfigOrigin,
    ConfigOriginPattern, ConfigPath, EnvNamePattern, Format, FormatHint,
};
use crate::{
    config::{LocalAccess, ProviderConfig},
    signal,
};

pub static CONFIG_PATHS: Mutex<Vec<ConfigPath>> = Mutex::new(Vec::new());

/// What pipeline config may use. All of it comes from start options, never from config.
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Environment variables that interpolation and VRL may read.
    pub envp: Option<EnvNamePattern>,
    /// Config that may use interpolation. VRL is not limited by it.
    pub interpolate_in: Vec<ConfigOriginPattern>,
    pub secrets: SecretsAccess,
}

impl LoadOptions {
    pub const fn from_flags(
        enable_env: Option<EnvNamePattern>,
        enable_interpolation: Vec<ConfigOriginPattern>,
        enable_secrets: bool,
    ) -> Self {
        Self {
            envp: enable_env,
            interpolate_in: enable_interpolation,
            secrets: SecretsAccess::from_flag(enable_secrets),
        }
    }

    fn interpolation(&self, origin: Option<&ConfigOrigin>) -> ConfigInterpolation {
        match (&self.envp, origin) {
            (Some(names), Some(origin))
                if self
                    .interpolate_in
                    .iter()
                    .any(|pattern| pattern.matches(origin)) =>
            {
                ConfigInterpolation::Allowed(names.clone())
            }
            _ => ConfigInterpolation::Disabled,
        }
    }

    fn interpolate(
        &self,
        table: Table,
        origin: Option<&ConfigOrigin>,
    ) -> Result<Table, Vec<String>> {
        self.interpolation(origin).apply(table).map_err(|errors| {
            let suffix =
                origin.map_or_else(String::new, |origin| format!(", config = \"{origin}\""));
            errors.into_iter().map(|error| error + &suffix).collect()
        })
    }

    /// Checks parsed config for secret placeholders, then interpolates environment variables.
    /// Config without an origin is never interpolated.
    pub fn apply(&self, table: Table, origin: Option<&ConfigOrigin>) -> Result<Table, Vec<String>> {
        match (
            self.secrets.check_placeholders(&table),
            self.interpolate(table, origin),
        ) {
            (Ok(()), result) => result,
            (Err(errors), Ok(_)) => Err(errors),
            (Err(errors), Err(more)) => Err(errors.into_iter().chain(more).collect()),
        }
    }

    /// The start options that grant the same, for a Vector process started from this one.
    pub fn start_options(&self) -> Vec<String> {
        let env = self
            .envp
            .iter()
            .map(|names| format!("--enable-env={}", names.as_str()));
        let interpolation = self
            .interpolate_in
            .iter()
            .map(|pattern| format!("--enable-interpolation={pattern}"));
        let secrets =
            (self.secrets == SecretsAccess::Enabled).then(|| "--enable-secrets".to_string());
        env.chain(interpolation).chain(secrets).collect()
    }
}

pub(super) fn read_dir<P: AsRef<Path> + Debug>(path: P) -> Result<ReadDir, Vec<String>> {
    path.as_ref()
        .read_dir()
        .map_err(|err| vec![format!("Could not read config dir: {:?}, {}.", path, err)])
}

pub(super) fn component_name<P: AsRef<Path> + Debug>(path: P) -> Result<String, Vec<String>> {
    path.as_ref()
        .file_stem()
        .and_then(|name| name.to_str())
        .map(|name| name.to_string())
        .ok_or_else(|| vec![format!("Couldn't get component name for file: {:?}", path)])
}

pub(super) fn open_file<P: AsRef<Path> + Debug>(path: P) -> Option<File> {
    match File::open(&path) {
        Ok(f) => Some(f),
        Err(error) => {
            if let std::io::ErrorKind::NotFound = error.kind() {
                error!(message = "Config file not found in path.", ?path);
                None
            } else {
                error!(message = "Error opening config file.", %error, ?path);
                None
            }
        }
    }
}

/// Merge the paths coming from different cli flags with different formats into
/// a unified list of paths with formats.
pub fn merge_path_lists(
    path_lists: Vec<(&[PathBuf], FormatHint)>,
) -> impl Iterator<Item = (PathBuf, FormatHint)> + '_ {
    path_lists
        .into_iter()
        .flat_map(|(paths, format)| paths.iter().cloned().map(move |path| (path, format)))
}

/// Expand a list of paths (potentially containing glob patterns) into real
/// config paths, replacing it with the default paths when empty.
pub fn process_paths(config_paths: &[ConfigPath]) -> Option<Vec<ConfigPath>> {
    let starting_paths = if !config_paths.is_empty() {
        config_paths.to_owned()
    } else {
        default_config_paths()
    };

    let mut paths = Vec::new();

    for config_path in &starting_paths {
        let config_pattern: &PathBuf = config_path.into();

        let matches: Vec<PathBuf> = match glob(config_pattern.to_str().expect("No ability to glob"))
        {
            Ok(glob_paths) => glob_paths.filter_map(Result::ok).collect(),
            Err(err) => {
                error!(message = "Failed to read glob pattern.", path = ?config_pattern, error = ?err);
                return None;
            }
        };

        if matches.is_empty() {
            error!(message = "Config file not found in path.", path = ?config_pattern);
            std::process::exit(exitcode::CONFIG);
        }

        match config_path {
            ConfigPath::File(_, format) => {
                for path in matches {
                    paths.push(ConfigPath::File(path, *format));
                }
            }
            ConfigPath::Dir(_) => {
                for path in matches {
                    paths.push(ConfigPath::Dir(path))
                }
            }
        }
    }

    paths.sort();
    paths.dedup();
    // Ignore poison error and let the current main thread continue running to do the cleanup.
    drop(
        CONFIG_PATHS
            .lock()
            .map(|mut guard| guard.clone_from(&paths)),
    );

    Some(paths)
}

pub fn load_from_paths(
    config_paths: &[ConfigPath],
    load_options: LoadOptions,
) -> Result<Config, Vec<String>> {
    let builder = load_builder_from_paths(config_paths, load_options)?;
    let (config, build_warnings) = builder.build_with_warnings()?;

    for warning in build_warnings {
        warn!("{}", warning);
    }

    Ok(config)
}

/// Loads a configuration from paths. Handle secret replacement and if a provider is present
/// in the builder, the config is used as bootstrapping for a remote source. Otherwise,
/// provider instantiation is skipped.
pub async fn load_from_paths_with_provider_and_secrets(
    config_paths: &[ConfigPath],
    signal_handler: &mut signal::SignalHandler,
    allow_empty: bool,
    allow_component_limit_overrides: bool,
    local_access: LocalAccess,
    load_options: LoadOptions,
) -> Result<Config, Vec<String>> {
    // Load secret backends first
    let mut secrets_backends_loader =
        load_secret_backends_from_paths(config_paths, load_options.clone())?;
    // And then, if needed, retrieve secrets from configured backends
    let mut builder = if secrets_backends_loader.has_secrets_to_retrieve() {
        debug!(message = "Secret placeholders found, retrieving secrets from configured backends.");
        let resolved_secrets = secrets_backends_loader
            .retrieve(&mut signal_handler.subscribe())
            .await
            .map_err(|e| vec![e])?;
        load_builder_from_paths_with_secrets(config_paths, resolved_secrets, load_options.clone())?
    } else {
        debug!(message = "No secret placeholder found, skipping secret resolution.");
        load_builder_from_paths(config_paths, load_options.clone())?
    };

    builder.allow_empty = allow_empty;

    validation::check_provider(&builder)?;
    signal_handler.clear();

    // If there's a provider, overwrite the existing config builder with the remote variant.
    if let Some(mut provider) = builder.provider {
        builder = provider.build(signal_handler, load_options.clone()).await?;
        debug!(message = "Provider configured.", provider = ?provider.get_component_name());
    }

    // Set after the provider swap above, which replaces the whole builder: a start option must
    // survive a config that came from a provider.
    builder.allow_component_limit_overrides = allow_component_limit_overrides;
    builder.local_access = local_access;
    builder.secrets = load_options.secrets;
    builder.envp = load_options.envp.clone();

    let (new_config, build_warnings) = builder.build_with_warnings()?;

    validation::check_buffer_preconditions(&new_config).await?;

    for warning in build_warnings {
        warn!("{}", warning);
    }

    Ok(new_config)
}

/// Iterators over `ConfigPaths`, and processes a file/dir according to a provided `Loader`.
fn loader_from_paths<T, L>(mut loader: L, config_paths: &[ConfigPath]) -> Result<T, Vec<String>>
where
    T: serde::de::DeserializeOwned,
    L: Loader<T> + Process,
{
    let mut errors = Vec::new();

    for config_path in config_paths {
        match config_path {
            ConfigPath::File(path, format_hint) => {
                match loader.load_from_file(
                    path,
                    format_hint
                        .or_else(move || Format::from_path(&path).ok())
                        .unwrap_or_default(),
                ) {
                    Ok(()) => {}
                    Err(errs) => errors.extend(errs),
                };
            }
            ConfigPath::Dir(path) => {
                match loader.load_from_dir(path) {
                    Ok(()) => {}
                    Err(errs) => errors.extend(errs),
                };
            }
        }
    }

    if errors.is_empty() {
        Ok(loader.take())
    } else {
        Err(errors)
    }
}

/// Uses `ConfigBuilderLoader` to process `ConfigPaths`, deserializing to a `ConfigBuilder`.
pub fn load_builder_from_paths(
    config_paths: &[ConfigPath],
    load_options: LoadOptions,
) -> Result<ConfigBuilder, Vec<String>> {
    loader_from_paths(ConfigBuilderLoader::new(load_options), config_paths)
}

/// Uses `ConfigBuilderLoader` to process `ConfigPaths`, performing secret replacement and deserializing to a `ConfigBuilder`
pub fn load_builder_from_paths_with_secrets(
    config_paths: &[ConfigPath],
    secrets: HashMap<String, String>,
    load_options: LoadOptions,
) -> Result<ConfigBuilder, Vec<String>> {
    loader_from_paths(
        ConfigBuilderLoader::with_secrets(secrets, load_options),
        config_paths,
    )
}

/// Uses `SourceLoader` to process `ConfigPaths`, deserializing to a toml `SourceMap`.
pub fn load_source_from_paths(
    config_paths: &[ConfigPath],
) -> Result<toml::value::Table, Vec<String>> {
    loader_from_paths(SourceLoader::new(), config_paths)
}

/// Uses `SecretBackendLoader` to process `ConfigPaths`, deserializing to a `SecretBackends`.
pub fn load_secret_backends_from_paths(
    config_paths: &[ConfigPath],
    load_options: LoadOptions,
) -> Result<SecretBackendLoader, Vec<String>> {
    loader_from_paths(SecretBackendLoader::new(load_options), config_paths)
}

/// Loads config text without env interpolation: a variable reference in `input` is an error.
pub fn load_from_str(input: &str, format: Format) -> Result<Config, Vec<String>> {
    let builder = load_from_inputs(std::iter::once((input.as_bytes(), format)))?;
    let (config, build_warnings) = builder.build_with_warnings()?;

    for warning in build_warnings {
        warn!("{}", warning);
    }

    Ok(config)
}

fn load_from_inputs(
    inputs: impl IntoIterator<Item = (impl std::io::Read, Format)>,
) -> Result<ConfigBuilder, Vec<String>> {
    let mut config = Config::builder();
    let mut errors = Vec::new();

    for (input, format) in inputs {
        if let Err(errs) =
            load(input, format, None, LoadOptions::default()).and_then(|n| config.append(n))
        {
            // TODO: add back paths
            errors.extend(errs.iter().map(|e| e.to_string()));
        }
    }

    if errors.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

pub fn prepare_input<R: std::io::Read>(mut input: R) -> Result<String, Vec<String>> {
    let mut source_string = String::new();
    input
        .read_to_string(&mut source_string)
        .map_err(|e| vec![e.to_string()])?;

    Ok(source_string)
}

pub fn load<R: std::io::Read, T>(
    input: R,
    format: Format,
    origin: Option<&ConfigOrigin>,
    load_options: LoadOptions,
) -> Result<T, Vec<String>>
where
    T: serde::de::DeserializeOwned,
{
    let table = load_options.apply(format::deserialize(&prepare_input(input)?, format)?, origin)?;

    toml::Value::Table(table)
        .try_into()
        .map_err(|error| vec![error.to_string()])
}

#[cfg(not(windows))]
fn default_path() -> PathBuf {
    "/etc/vector/vector.yaml".into()
}

#[cfg(windows)]
fn default_path() -> PathBuf {
    let program_files =
        std::env::var("ProgramFiles").expect("%ProgramFiles% environment variable must be defined");
    format!("{}\\Vector\\config\\vector.yaml", program_files).into()
}

fn default_config_paths() -> Vec<ConfigPath> {
    #[cfg(not(windows))]
    let default_path = default_path();
    #[cfg(windows)]
    let default_path = default_path();

    vec![ConfigPath::File(default_path, Some(Format::Yaml))]
}

#[cfg(all(
    test,
    feature = "sinks-elasticsearch",
    feature = "transforms-sample",
    feature = "sources-demo_logs",
    feature = "sinks-console"
))]
mod tests {
    use std::path::PathBuf;

    use super::load_builder_from_paths;
    use crate::config::{ComponentKey, ConfigPath, LoadOptions};

    #[test]
    fn load_namespacing_folder() {
        let path = PathBuf::from(".")
            .join("tests")
            .join("namespacing")
            .join("success");
        let configs = vec![ConfigPath::Dir(path)];
        let builder = load_builder_from_paths(&configs, LoadOptions::default()).unwrap();
        assert!(builder
            .transforms
            .contains_key(&ComponentKey::from("apache_parser")));
        assert!(builder
            .sources
            .contains_key(&ComponentKey::from("apache_logs")));
        assert!(builder
            .sinks
            .contains_key(&ComponentKey::from("es_cluster")));
        assert_eq!(builder.tests.len(), 2);
    }

    #[test]
    fn load_namespacing_ignore_invalid() {
        let path = PathBuf::from(".")
            .join("tests")
            .join("namespacing")
            .join("ignore-invalid");
        let configs = vec![ConfigPath::Dir(path)];
        load_builder_from_paths(&configs, LoadOptions::default()).unwrap();
    }

    #[test]
    fn load_directory_ignores_unknown_file_formats() {
        let path = PathBuf::from(".")
            .join("tests")
            .join("config-dir")
            .join("ignore-unknown");
        let configs = vec![ConfigPath::Dir(path)];
        load_builder_from_paths(&configs, LoadOptions::default()).unwrap();
    }

    #[test]
    fn load_directory_globals() {
        let path = PathBuf::from(".")
            .join("tests")
            .join("config-dir")
            .join("globals");
        let configs = vec![ConfigPath::Dir(path)];
        load_builder_from_paths(&configs, LoadOptions::default()).unwrap();
    }

    #[test]
    fn load_directory_globals_duplicates() {
        let path = PathBuf::from(".")
            .join("tests")
            .join("config-dir")
            .join("globals-duplicate");
        let configs = vec![ConfigPath::Dir(path)];
        load_builder_from_paths(&configs, LoadOptions::default()).unwrap();
    }
}

#[cfg(test)]
mod interpolation_tests {
    use std::{io::Write, path::Path};

    use super::{load_builder_from_paths, load_from_str, load_secret_backends_from_paths};
    use crate::config::{ConfigOrigin, ConfigPath, Format, LoadOptions};

    fn config_file(text: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
        file.write_all(text.as_bytes()).unwrap();
        file
    }

    fn paths(file: &tempfile::NamedTempFile) -> Vec<ConfigPath> {
        vec![ConfigPath::File(
            file.path().to_path_buf(),
            Some(Format::Yaml),
        )]
    }

    fn origin(path: &Path) -> String {
        ConfigOrigin::from_file(path).unwrap().to_string()
    }

    fn options(names: &str, interpolate_in: &[&str]) -> LoadOptions {
        LoadOptions::from_flags(
            Some(names.parse().unwrap()),
            interpolate_in
                .iter()
                .map(|pattern| pattern.parse().unwrap())
                .collect(),
            false,
        )
    }

    fn disabled(path: &Path) -> String {
        format!(
            "Env interpolation is disabled. name = \"HOME\", config = \"{}\"",
            origin(path)
        )
    }

    #[test]
    fn config_referencing_env_var_is_refused_when_interpolation_disabled() {
        let file = config_file("data_dir: \"${HOME}\"\n");
        let disabled = vec![disabled(file.path())];
        assert_eq!(
            load_builder_from_paths(&paths(&file), LoadOptions::default()).err(),
            Some(disabled.clone())
        );
        assert_eq!(
            load_secret_backends_from_paths(&paths(&file), LoadOptions::default()).err(),
            Some(disabled)
        );
    }

    #[test]
    fn config_referencing_env_var_is_interpolated_when_interpolation_enabled() {
        let home = std::env::var("HOME").expect("HOME must be set for this test");
        let file = config_file("data_dir: \"${HOME}\"\n");
        for pattern in ["all", &origin(file.path())] {
            let builder =
                load_builder_from_paths(&paths(&file), options("HOME", &[pattern])).unwrap();
            assert_eq!(
                builder.global.data_dir,
                Some(home.clone().into()),
                "{pattern}"
            );
        }
    }

    #[test]
    fn config_referencing_allowed_env_var_is_refused_when_no_pattern_matches_its_file() {
        let file = config_file("data_dir: \"${HOME}\"\n");
        for patterns in [&[][..], &["file:///foo/**", "http://foo/**"]] {
            assert_eq!(
                load_builder_from_paths(&paths(&file), options("HOME", patterns)).err(),
                Some(vec![disabled(file.path())]),
                "{patterns:?}"
            );
            assert_eq!(
                load_secret_backends_from_paths(&paths(&file), options("HOME", patterns)).err(),
                Some(vec![disabled(file.path())]),
                "{patterns:?}"
            );
        }
    }

    #[test]
    fn each_file_of_a_config_dir_is_checked_on_its_own() {
        let home = std::env::var("HOME").expect("HOME must be set for this test");
        let dir = tempfile::tempdir().unwrap();
        let (root, sink) = (
            dir.path().join("foo.yaml"),
            dir.path().join("sinks/bar.yaml"),
        );
        std::fs::create_dir(dir.path().join("sinks")).unwrap();
        std::fs::write(&root, "data_dir: \"${HOME}\"\n").unwrap();
        std::fs::write(&sink, "type: blackhole\ninputs: [\"${HOME}\"]\n").unwrap();
        let load = |patterns: &[&str]| {
            load_builder_from_paths(
                &[ConfigPath::Dir(dir.path().to_path_buf())],
                options("HOME", patterns),
            )
        };
        let (root_only, sink_only) = (origin(&root), origin(&sink));
        let below = origin(&dir.path().join("**"));

        assert_eq!(load(&[&root_only]).err(), Some(vec![disabled(&sink)]));
        assert_eq!(load(&[&sink_only]).err(), Some(vec![disabled(&root)]));
        assert_eq!(
            load(&[&origin(&dir.path().join("*"))]).err(),
            Some(vec![disabled(&sink)])
        );
        for patterns in [
            &[root_only.as_str(), sink_only.as_str()][..],
            &[below.as_str()],
        ] {
            let builder = load(patterns).unwrap();
            assert_eq!(builder.global.data_dir, Some(home.clone().into()));
            assert_eq!(
                builder.sinks[0].inputs.iter().collect::<Vec<_>>(),
                vec![&home]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_is_matched_by_the_path_it_is_opened_with() {
        let file = config_file("data_dir: \"${HOME}\"\n");
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("foo.yaml");
        std::os::unix::fs::symlink(file.path(), &link).unwrap();
        let link_path = [ConfigPath::File(link.clone(), None)];

        assert!(load_builder_from_paths(&link_path, options("HOME", &[&origin(&link)])).is_ok());
        assert_eq!(
            load_builder_from_paths(&link_path, options("HOME", &[&origin(file.path())])).err(),
            Some(vec![disabled(&link)])
        );
    }

    #[test]
    fn config_text_without_an_origin_is_not_interpolated() {
        assert_eq!(
            load_from_str("data_dir: \"${HOME}\"\n", Format::Yaml).err(),
            Some(vec![
                "Env interpolation is disabled. name = \"HOME\"".to_string()
            ])
        );
        assert!(options("HOME", &["all"])
            .apply(toml::from_str("data_dir = \"${HOME}\"").unwrap(), None)
            .is_err());
    }

    #[test]
    fn start_options_repeat_the_options_they_were_made_from() {
        assert_eq!(LoadOptions::default().start_options(), Vec::<String>::new());
        assert_eq!(
            LoadOptions::from_flags(
                Some("FOO|BAR".parse().unwrap()),
                vec![
                    "all".parse().unwrap(),
                    "file:///foo/*.yaml".parse().unwrap()
                ],
                true
            )
            .start_options(),
            vec![
                "--enable-env=FOO|BAR",
                "--enable-interpolation=all",
                "--enable-interpolation=file:///foo/*.yaml",
                "--enable-secrets",
            ]
        );
    }

    #[test]
    fn config_referencing_env_var_the_pattern_does_not_match_is_refused() {
        let file = config_file("data_dir: \"${HOME}\"\n");
        let options = || options("FOO_.+", &["all"]);
        let refused = vec![format!(
            "Env variable is not allowed. name = \"HOME\", config = \"{}\"",
            origin(file.path())
        )];
        assert_eq!(
            load_builder_from_paths(&paths(&file), options()).err(),
            Some(refused.clone())
        );
        assert_eq!(
            load_secret_backends_from_paths(&paths(&file), options()).err(),
            Some(refused)
        );
    }

    #[tokio::test]
    async fn vrl_reads_only_env_vars_the_start_option_allows_even_without_interpolation() {
        crate::test_util::trace_init();
        let file = config_file(
            r#"
transforms:
  foo:
    type: remap
    inputs: []
    source: '.transform = get_env_var("PATH") ?? "default"'
tests:
  - name: bar
    inputs:
      - insert_at: foo
        type: vrl
        source: '.input = get_env_var("PATH") ?? "default"'
    outputs:
      - extract_from: foo
        conditions:
          - type: vrl
            source: |
              condition = get_env_var("PATH") ?? "default"
              .input == condition && .transform == condition && (condition != "default") == ALLOWED
"#,
        );
        for (names, allowed) in [(None, false), (Some("FOO_.+"), false), (Some("PATH"), true)] {
            let text = std::fs::read_to_string(file.path()).unwrap();
            let file = config_file(&text.replace("ALLOWED", &allowed.to_string()));
            let options =
                LoadOptions::from_flags(names.map(|names| names.parse().unwrap()), vec![], false);
            let builder = load_builder_from_paths(&paths(&file), options).unwrap();
            for test in crate::config::build_unit_tests(builder).await.unwrap() {
                assert_eq!(test.run().await.errors, Vec::<String>::new(), "{names:?}");
            }
        }
    }

    #[test]
    fn escaped_dollar_loads_as_literal_when_interpolation_disabled() {
        let file = config_file("data_dir: \"/var/lib/$$HOME\"\n");
        let builder = load_builder_from_paths(&paths(&file), LoadOptions::default()).unwrap();
        assert_eq!(builder.global.data_dir, Some("/var/lib/$HOME".into()));
    }
}

#[cfg(test)]
mod secrets_tests {
    use std::io::Write;

    use super::{load_builder_from_paths, load_secret_backends_from_paths, LoadOptions};
    use crate::config::{ConfigPath, Format};

    const BACKEND: &str = "secret:\n  foo:\n    type: test\n    replacement: bar\n";

    fn config_file(text: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
        file.write_all(text.as_bytes()).unwrap();
        file
    }

    fn paths(file: &tempfile::NamedTempFile) -> Vec<ConfigPath> {
        vec![ConfigPath::File(
            file.path().to_path_buf(),
            Some(Format::Yaml),
        )]
    }

    fn build_errors(file: &tempfile::NamedTempFile, options: LoadOptions) -> Vec<String> {
        let mut builder = load_builder_from_paths(&paths(file), options).unwrap();
        builder.allow_empty = true;
        builder.build().err().unwrap_or_default()
    }

    #[test]
    fn placeholder_is_refused_before_any_backend_is_asked_when_secrets_disabled() {
        let file = config_file(&format!("{BACKEND}data_dir: \"/tmp/SECRET[foo.baz]\"\n"));
        assert_eq!(
            load_secret_backends_from_paths(&paths(&file), LoadOptions::default()).err(),
            Some(vec![
                "Secrets are disabled. placeholder = \"SECRET[foo.baz]\"".to_string()
            ])
        );
    }

    #[test]
    fn backend_block_is_refused_even_without_placeholders_when_secrets_disabled() {
        let file = config_file(BACKEND);
        assert_eq!(
            build_errors(&file, LoadOptions::default()),
            vec!["Secrets are disabled. backend = \"foo\"".to_string()]
        );
    }

    #[test]
    fn backend_block_and_placeholder_load_when_secrets_enabled() {
        let file = config_file(&format!("{BACKEND}data_dir: \"/tmp/SECRET[foo.baz]\"\n"));
        let options = LoadOptions::from_flags(None, vec![], true);
        assert_eq!(
            load_secret_backends_from_paths(&paths(&file), options.clone())
                .map(|loader| loader.has_secrets_to_retrieve()),
            Ok(true)
        );
        assert_eq!(build_errors(&file, options), Vec::<String>::new());
    }
}
