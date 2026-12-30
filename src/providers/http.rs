use async_stream::stream;
use bytes::Buf;
use futures::Stream;
use hyper::Body;
use indexmap::IndexMap;
use tokio::time;
use url::Url;
use vector_lib::configurable::configurable_component;

use crate::{
    config::{self, provider::ProviderConfig, LoadOptions, ProxyConfig},
    http::HttpClient,
    signal,
    tls::{TlsConfig, TlsSettings},
};

use super::BuildResult;

/// Request settings.
#[configurable_component]
#[derive(Clone, Debug)]
pub struct RequestConfig {
    /// HTTP headers to add to the request.
    #[serde(default)]
    pub headers: IndexMap<String, String>,
}

impl Default for RequestConfig {
    fn default() -> Self {
        Self {
            headers: IndexMap::new(),
        }
    }
}

/// Configuration for the `http` provider.
#[configurable_component(provider("http"))]
#[derive(Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct HttpConfig {
    /// URL for the HTTP provider.
    url: Option<Url>,

    #[configurable(derived)]
    request: RequestConfig,

    /// How often to poll the provider, in seconds.
    poll_interval_secs: u64,

    #[serde(flatten)]
    tls_options: Option<TlsConfig>,

    #[configurable(derived)]
    #[serde(default, skip_serializing_if = "crate::serde::is_default")]
    proxy: ProxyConfig,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            url: None,
            request: RequestConfig::default(),
            poll_interval_secs: 30,
            tls_options: None,
            proxy: Default::default(),
        }
    }
}

/// Makes an HTTP request to the provided endpoint, returning the String body.
async fn http_request(
    url: &Url,
    tls_options: Option<&TlsConfig>,
    headers: &IndexMap<String, String>,
    proxy: &ProxyConfig,
) -> Result<bytes::Bytes, &'static str> {
    let tls_settings = TlsSettings::from_options(tls_options).map_err(|_| "Invalid TLS options")?;
    let http_client =
        HttpClient::<Body>::new(tls_settings, proxy, &crate::app_info()).map_err(|_| "Invalid TLS settings")?;

    // Build HTTP request.
    let mut builder = http::request::Builder::new().uri(url.to_string());

    // Augment with headers. These may be required e.g. for authentication to
    // private endpoints.
    for (header, value) in headers.iter() {
        builder = builder.header(header.as_str(), value.as_str());
    }

    let request = builder
        .body(Body::empty())
        .map_err(|_| "Couldn't create HTTP request")?;

    info!(
        message = "Attempting to retrieve configuration.",
        url = ?url.as_str()
    );

    let response = http_client.send(request).await.map_err(|err| {
        let message = "HTTP error";
        error!(
            message = ?message,
            error = ?err,
            url = ?url.as_str());
        message
    })?;

    info!(message = "Response received.", url = ?url.as_str());

    hyper::body::to_bytes(response.into_body())
        .await
        .map_err(|err| {
            let message = "Error interpreting response.";
            let cause = err.into_cause();
            error!(
                    message = ?message,
                    error = ?cause);

            message
        })
}

/// Calls `http_request`, serializing the result to a `ConfigBuilder`.
async fn http_request_to_config_builder(
    url: &Url,
    tls_options: Option<&TlsConfig>,
    headers: &IndexMap<String, String>,
    proxy: &ProxyConfig,
    load_options: LoadOptions,
) -> BuildResult {
    let config_str = http_request(url, tls_options, headers, proxy)
        .await
        .map_err(|e| vec![e.to_owned()])?;

    config::load(
        config_str.chunk(),
        crate::config::format::Format::Toml,
        Some(&config::ConfigOrigin::from_url(url)),
        load_options,
    )
}

/// Polls the HTTP endpoint after/every `poll_interval_secs`, returning a stream of `ConfigBuilder`.
fn poll_http(
    poll_interval_secs: u64,
    url: Url,
    tls_options: Option<TlsConfig>,
    headers: IndexMap<String, String>,
    proxy: ProxyConfig,
    load_options: LoadOptions,
) -> impl Stream<Item = signal::SignalTo> {
    let duration = time::Duration::from_secs(poll_interval_secs);
    let mut interval = time::interval_at(time::Instant::now() + duration, duration);

    stream! {
        loop {
            interval.tick().await;

            match http_request_to_config_builder(&url, tls_options.as_ref(), &headers, &proxy, load_options.clone()).await {
                Ok(config_builder) => yield signal::SignalTo::ReloadFromConfigBuilder(config_builder),
                Err(errors) => for error in errors {
                    error!(
                        message = "Could not load configuration from the provider, keeping the current one.",
                        %error,
                        url = %config::ConfigOrigin::from_url(&url));
                },
            };

            info!(
                message = "HTTP provider is waiting.",
                poll_interval_secs = ?poll_interval_secs,
                url = ?url.as_str());
        }
    }
}

impl ProviderConfig for HttpConfig {
    async fn build(
        &mut self,
        signal_handler: &mut signal::SignalHandler,
        load_options: LoadOptions,
    ) -> BuildResult {
        let url = self
            .url
            .take()
            .ok_or_else(|| vec!["URL is required for the `http` provider.".to_owned()])?;

        let tls_options = self.tls_options.take();
        let poll_interval_secs = self.poll_interval_secs;
        let request = self.request.clone();

        let proxy = ProxyConfig::from_env().merge(&self.proxy);
        let config_builder = http_request_to_config_builder(
            &url,
            tls_options.as_ref(),
            &request.headers,
            &proxy,
            load_options.clone(),
        )
        .await?;

        // Poll for changes to remote configuration.
        signal_handler.add(poll_http(
            poll_interval_secs,
            url,
            tls_options,
            request.headers.clone(),
            proxy.clone(),
            load_options,
        ));

        Ok(config_builder)
    }
}

impl_generate_config_from_default!(HttpConfig);

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        convert::Infallible,
        io::Write,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use hyper::{
        service::{make_service_fn, service_fn},
        Body, Response, Server,
    };
    use url::Url;

    use super::HttpConfig;
    use crate::{
        config::{
            load_from_paths_with_provider_and_secrets, Config, ConfigPath, LoadOptions,
            LocalAccess, ProviderConfig,
        },
        signal::{SignalHandler, SignalTo},
    };

    const REFERENCING_HOME: &str = r#"
        data_dir = "${HOME}"
        sources.foo.type = "test_basic"
        sinks.bar = { type = "test_basic", inputs = ["foo"] }
    "#;

    /// Serves each text once, in order, and then keeps serving the last one.
    fn serve(texts: &[&'static str]) -> Url {
        let texts = Arc::new(Mutex::new(texts.iter().copied().collect::<VecDeque<_>>()));
        let server = Server::bind(&SocketAddr::from(([127, 0, 0, 1], 0))).serve(make_service_fn(
            move |_| {
                let texts = Arc::clone(&texts);
                async move {
                    Ok::<_, Infallible>(service_fn(move |_| {
                        let mut texts = texts.lock().unwrap();
                        let text = texts[0];
                        if texts.len() > 1 {
                            texts.pop_front();
                        }
                        async move { Ok::<_, Infallible>(Response::new(Body::from(text))) }
                    }))
                }
            },
        ));
        let url = format!("http://{}/foo/bar", server.local_addr());
        tokio::spawn(server);
        url.parse().unwrap()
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

    fn disabled(origin: &str) -> String {
        format!("Env interpolation is disabled. name = \"HOME\", config = \"{origin}\"")
    }

    fn home() -> String {
        std::env::var("HOME").expect("HOME must be set for this test")
    }

    fn provider(url: &Url) -> HttpConfig {
        HttpConfig {
            url: Some(url.clone()),
            poll_interval_secs: 1,
            ..HttpConfig::default()
        }
    }

    #[tokio::test]
    async fn fetched_config_is_interpolated_when_a_pattern_matches_its_url() {
        let url = serve(&[REFERENCING_HOME]);
        let parent = url.join("*").unwrap();
        for pattern in ["all", url.as_str(), parent.as_str()] {
            let builder = provider(&url)
                .build(&mut SignalHandler::new().0, options("HOME", &[pattern]))
                .await
                .unwrap();
            assert_eq!(builder.global.data_dir, Some(home().into()), "{pattern}");
        }
    }

    #[tokio::test]
    async fn fetched_config_referencing_env_var_is_refused_when_no_pattern_matches_its_url() {
        let url = serve(&[REFERENCING_HOME]);
        let sibling = url.join("baz").unwrap();
        let mut other_port = url.clone();
        other_port.set_port(Some(1)).unwrap();
        for patterns in [
            &[][..],
            &["file:///**"],
            &[sibling.as_str(), other_port.as_str()],
        ] {
            let errors = provider(&url)
                .build(&mut SignalHandler::new().0, options("HOME", patterns))
                .await
                .err();
            assert_eq!(errors, Some(vec![disabled(url.as_str())]), "{patterns:?}");
        }
    }

    #[tokio::test]
    async fn fetched_config_referencing_env_var_that_is_not_allowed_is_refused() {
        let url = serve(&[REFERENCING_HOME]);
        let errors = provider(&url)
            .build(&mut SignalHandler::new().0, options("FOO", &["all"]))
            .await
            .err();
        assert_eq!(
            errors,
            Some(vec![format!(
                "Env variable is not allowed. name = \"HOME\", config = \"{url}\""
            )])
        );
    }

    #[tokio::test]
    async fn polled_config_is_interpolated_only_when_a_pattern_matches_its_url() {
        for allowed in [true, false] {
            // Config that is refused is not sent, so the one after it comes first.
            let url = serve(&["", REFERENCING_HOME, r#"data_dir = "/foo""#]);
            let pattern = if allowed { url.as_str() } else { "file:///**" };
            let (mut handler, mut signals) = SignalHandler::new();
            provider(&url)
                .build(&mut handler, options("HOME", &[pattern]))
                .await
                .unwrap();
            let first = tokio::time::timeout(Duration::from_secs(10), signals.recv())
                .await
                .expect("provider must poll")
                .unwrap();
            let expected = if allowed { home() } else { "/foo".to_string() };
            match first {
                SignalTo::ReloadFromConfigBuilder(builder) => {
                    assert_eq!(builder.global.data_dir, Some(expected.into()));
                }
                other => panic!("unexpected signal {other:?}"),
            }
        }
    }

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl Write for Logs {
        fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(text)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn refused_polled_config_is_logged_as_an_error() {
        let logs = Logs::default();
        let writer = logs.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::ERROR)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let url = serve(&["", REFERENCING_HOME, ""]);
        let (mut handler, mut signals) = SignalHandler::new();
        provider(&url)
            .build(&mut handler, options("HOME", &[]))
            .await
            .unwrap();
        // The first config sent follows the refused one.
        tokio::time::timeout(Duration::from_secs(20), signals.recv())
            .await
            .expect("provider must poll")
            .unwrap();

        let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let refused = logs
            .lines()
            .filter(|line| line.contains(&disabled(url.as_str())))
            .collect::<Vec<_>>();
        assert_eq!(refused.len(), 1, "{logs}");
        assert!(refused[0].contains("ERROR"), "{logs}");
        assert!(refused[0].ends_with(&format!("url={url}")), "{logs}");
    }

    async fn load_through_bootstrap(
        bootstrap: &str,
        interpolate_in: impl FnOnce(String) -> Vec<String>,
    ) -> (String, Result<Config, Vec<String>>) {
        let mut file = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();
        file.write_all(bootstrap.as_bytes()).unwrap();
        let origin = crate::config::ConfigOrigin::from_file(file.path())
            .unwrap()
            .to_string();
        let patterns = interpolate_in(origin.clone());
        let patterns = patterns.iter().map(String::as_str).collect::<Vec<_>>();
        let config = load_from_paths_with_provider_and_secrets(
            &[ConfigPath::File(file.path().to_path_buf(), None)],
            &mut SignalHandler::new().0,
            true,
            false,
            LocalAccess::from_flag(false),
            options("HOME", &patterns),
        )
        .await;
        (origin, config)
    }

    #[tokio::test]
    async fn bootstrap_file_and_the_url_it_names_are_checked_separately() {
        let url = serve(&[REFERENCING_HOME]);
        let provider = format!("[provider]\ntype = \"http\"\nurl = \"{url}\"\n");
        let referencing = format!("{provider}request.headers.foo = \"${{HOME}}\"\n");

        let (_, config) = load_through_bootstrap(&provider, |_| vec![url.to_string()]).await;
        assert_eq!(config.unwrap().global.data_dir, Some(home().into()));

        let (_, config) = load_through_bootstrap(&provider, |file| vec![file]).await;
        assert_eq!(config.err(), Some(vec![disabled(url.as_str())]));

        let (file, config) = load_through_bootstrap(&referencing, |_| vec![url.to_string()]).await;
        assert_eq!(config.err(), Some(vec![disabled(&file)]));

        let (_, config) =
            load_through_bootstrap(&referencing, |file| vec![file, url.to_string()]).await;
        assert_eq!(config.unwrap().global.data_dir, Some(home().into()));
    }
}
