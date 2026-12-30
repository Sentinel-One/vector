use std::{fmt, path::Path, str::FromStr};

use glob::{MatchOptions, Pattern};
use url::Url;

/// Where a piece of config was read from: a file or a provider's URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigOrigin(Url);

impl ConfigOrigin {
    /// Symlinks are kept as they are: Kubernetes mounts config files as links to paths that change.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        std::path::absolute(path)
            .ok()
            .and_then(|path| Url::from_file_path(path).ok())
            // Parsed again to resolve `..`, which `from_file_path` keeps: `/foo/../bar` must not
            // match `/foo/**`.
            .and_then(|url| Url::parse(url.as_str()).ok())
            .map(Self)
            .ok_or_else(|| format!("Config path cannot be made absolute. path = {path:?}"))
    }

    /// Drops credentials, since the origin is shown in errors.
    pub fn from_url(url: &Url) -> Self {
        let mut url = url.clone();
        // These fail only for a URL without a host, which has no credentials.
        _ = url.set_username("");
        _ = url.set_password(None);
        Self(url)
    }
}

impl fmt::Display for ConfigOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Which config origins a start option applies to: `all`, or a URL whose path is a glob.
#[derive(Clone, Debug)]
pub enum ConfigOriginPattern {
    All,
    Url { url: Url, path: Pattern },
}

impl ConfigOriginPattern {
    const PATH_MATCHING: MatchOptions = MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };

    pub fn matches(&self, ConfigOrigin(origin): &ConfigOrigin) -> bool {
        match self {
            Self::All => true,
            Self::Url { url, path } => {
                url.scheme() == origin.scheme()
                    && url.host() == origin.host()
                    && url.port_or_known_default() == origin.port_or_known_default()
                    && url.query() == origin.query()
                    && path.matches_with(origin.path(), Self::PATH_MATCHING)
            }
        }
    }

    fn check_url(text: &str, url: &Url) -> Result<(), &'static str> {
        match url.scheme() {
            // `file://foo/bar` would otherwise mean `/bar` on the host `foo`.
            "file" if !text.starts_with("file:///") => {
                Err("a file needs an absolute path, as in file:///foo/bar.yaml")
            }
            "file" if url.query().is_some() => Err("write `?` in a file name as %3F"),
            "file" if url.fragment().is_some() => Err("write `#` in a file name as %23"),
            "file" => Ok(()),
            "http" | "https" if url.host_str().is_some_and(|host| host.contains('*')) => {
                Err("wildcards are allowed only in the path")
            }
            "http" | "https" if !url.username().is_empty() || url.password().is_some() => {
                Err("credentials are not allowed")
            }
            "http" | "https" if url.fragment().is_some() => Err("a fragment is not allowed"),
            "http" | "https" => Ok(()),
            _ => Err("the protocol must be file, http or https"),
        }
    }
}

impl FromStr for ConfigOriginPattern {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "all" {
            Ok(Self::All)
        } else {
            let url = Url::parse(text)
                .map_err(|error| format!("neither `all` nor a URL with a protocol: {error}"))?;
            Self::check_url(text, &url)?;
            // Written the way `ConfigOrigin::from_file` writes a path, e.g. without repeated slashes.
            let url = url
                .to_file_path()
                .and_then(Url::from_file_path)
                .unwrap_or(url);
            let path = Pattern::new(url.path()).map_err(|error| error.to_string())?;
            Ok(Self::Url { url, path })
        }
    }
}

impl fmt::Display for ConfigOriginPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("all"),
            Self::Url { url, .. } => url.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use url::Url;

    use super::{ConfigOrigin, ConfigOriginPattern};

    fn pattern(text: &str) -> ConfigOriginPattern {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {error}"))
    }

    fn http(url: &str) -> ConfigOrigin {
        ConfigOrigin::from_url(&Url::parse(url).unwrap())
    }

    #[cfg(unix)]
    fn file(path: &str) -> ConfigOrigin {
        ConfigOrigin::from_file(Path::new(path)).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn file_pattern_matches_only_the_files_it_names() {
        for (text, matching, other) in [
            (
                "file:///etc/foo/a.yaml",
                &["/etc/foo/a.yaml", "/etc/foo//a.yaml", "/etc/./foo/a.yaml"][..],
                &[
                    "/etc/foo/b.yaml",
                    "/a.yaml",
                    "/x/etc/foo/a.yaml",
                    "/etc/foo/a.yaml/b",
                ][..],
            ),
            (
                "file:///etc/foo/*.yaml",
                &["/etc/foo/a.yaml", "/etc/foo/.a.yaml"],
                &[
                    "/etc/foo/a.toml",
                    "/etc/foo/sinks/a.yaml",
                    "/etc/foobar/a.yaml",
                ],
            ),
            (
                "file:///etc/foo/**",
                &[
                    "/etc/foo/a.yaml",
                    "/etc/foo/sinks/a.yaml",
                    "/etc/bar/../foo/a.yaml",
                ],
                &[
                    "/etc/foobar/a.yaml",
                    "/etc/foo/../bar/a.yaml",
                    "/etc/a.yaml",
                ],
            ),
            (
                "file:///etc/**/a.yaml",
                &["/etc/a.yaml", "/etc/foo/bar/a.yaml"],
                &["/etc/foo/b.yaml", "/a.yaml"],
            ),
            (
                "file:///etc/[fb]oo/[!a].yaml",
                &["/etc/foo/b.yaml", "/etc/boo/c.yaml"],
                &["/etc/zoo/b.yaml", "/etc/foo/a.yaml", "/etc/[fb]oo/b.yaml"],
            ),
            (
                "file:///etc/[[]x]/a.yaml",
                &["/etc/[x]/a.yaml"],
                &["/etc/x/a.yaml"],
            ),
            ("file:///**", &["/a.yaml", "/etc/foo/a.yaml"], &[]),
        ] {
            let pattern = pattern(text);
            for path in matching {
                assert!(pattern.matches(&file(path)), "{text} must match {path}");
            }
            for path in other {
                assert!(
                    !pattern.matches(&file(path)),
                    "{text} must not match {path}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_names_with_special_characters_match_their_pattern() {
        for (text, path) in [
            ("file:///a b/{c}.yaml", "/a b/{c}.yaml"),
            ("file:///a%20b/c.yaml", "/a b/c.yaml"),
            ("file:///é/*.yaml", "/é/ü.yaml"),
            ("file:///100%25/a%23b%3F.yaml", "/100%/a#b?.yaml"),
            ("file:///100%/a.yaml", "/100%/a.yaml"),
            ("file:///foo//bar/*.yaml", "/foo/bar/a.yaml"),
        ] {
            assert!(
                pattern(text).matches(&file(path)),
                "{text} must match {path}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn file_pattern_matches_windows_paths() {
        let file = |path| ConfigOrigin::from_file(Path::new(path)).unwrap();
        let pattern = pattern("file:///C:/foo/*.yaml");
        assert!(pattern.matches(&file(r"C:\foo\a.yaml")));
        assert!(!pattern.matches(&file(r"C:\bar\a.yaml")));
        assert!(!pattern.matches(&file(r"D:\foo\a.yaml")));
    }

    #[test]
    fn relative_config_path_matches_by_its_absolute_path() {
        let dir = std::env::current_dir().unwrap();
        let origin = ConfigOrigin::from_file(Path::new("foo.yaml")).unwrap();
        let text = Url::from_file_path(dir.join("foo.yaml")).unwrap();
        assert!(pattern(text.as_str()).matches(&origin));
        assert!(!pattern("file:///foo.yaml").matches(&origin));
    }

    #[test]
    fn http_pattern_matches_only_the_urls_it_names() {
        for (text, matching, other) in [
            (
                "http://foo:8000/bar",
                &[
                    "http://foo:8000/bar",
                    "http://FOO:8000/bar",
                    "http://foo:8000/x/../bar",
                ][..],
                &[
                    "https://foo:8000/bar",
                    "http://baz:8000/bar",
                    "http://foo.baz:8000/bar",
                    "http://foo:8001/bar",
                    "http://foo/bar",
                    "http://foo:8000/bar/",
                    "http://foo:8000/bar?a=1",
                    "http://foo:8000@baz/bar",
                ][..],
            ),
            (
                "http://foo:8000/bar/*",
                &["http://foo:8000/bar/a"],
                &[
                    "http://foo:8000/bar/a/b",
                    "http://foo:8000/bar/../a",
                    "http://foo:8000/a",
                ],
            ),
            (
                "http://foo:8000/**",
                &["http://foo:8000/", "http://foo:8000/bar/a"],
                &["http://baz:8000/bar/a", "http://foo:8000@baz/bar"],
            ),
            (
                "http://foo/bar?a=1",
                &["http://foo:80/bar?a=1", "http://user:pass@foo/bar?a=1"],
                &[
                    "http://foo/bar",
                    "http://foo/bar?a=2",
                    "http://foo/bar?a=1&b=2",
                ],
            ),
            (
                "http://[::1]:8000/[ab]",
                &["http://[::1]:8000/a"],
                &["http://[::1]:8000/c", "http://[::2]:8000/a"],
            ),
            (
                "https://foo/bar",
                &["https://foo:443/bar"],
                &["http://foo/bar", "http://foo:443/bar"],
            ),
        ] {
            let pattern = pattern(text);
            for url in matching {
                assert!(pattern.matches(&http(url)), "{text} must match {url}");
            }
            for url in other {
                assert!(!pattern.matches(&http(url)), "{text} must not match {url}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_and_http_patterns_do_not_match_each_other_but_all_matches_both() {
        let (path, url) = (file("/foo/a.yaml"), http("http://foo/a.yaml"));
        assert!(!pattern("file:///**").matches(&url));
        assert!(!pattern("http://foo/**").matches(&path));
        assert!(pattern("all").matches(&path));
        assert!(pattern("all").matches(&url));
    }

    #[test]
    fn text_that_is_neither_all_nor_a_usable_url_is_refused() {
        const NOT_A_URL: &str = "neither `all` nor a URL with a protocol";
        for (text, reason) in [
            ("", NOT_A_URL),
            ("ALL", NOT_A_URL),
            ("*", NOT_A_URL),
            (".+", NOT_A_URL),
            ("FOO_.+|BAR", NOT_A_URL),
            ("/etc/foo/a.yaml", NOT_A_URL),
            ("file://etc/foo/a.yaml", "file:///foo/bar.yaml"),
            ("file:etc/foo/a.yaml", "file:///foo/bar.yaml"),
            ("file:///etc/a?.yaml", "%3F"),
            ("file:///etc/a#.yaml", "%23"),
            ("file:///etc/[a.yaml", "invalid range pattern"),
            ("file:///etc/**.yaml", "recursive wildcards"),
            ("http://*/bar", "only in the path"),
            ("http://*.foo/bar", "only in the path"),
            ("http://foo:*/bar", "invalid port number"),
            ("http://user:pass@foo/bar", "credentials"),
            ("http://foo/bar#baz", "fragment"),
            ("http://foo/[a", "invalid range pattern"),
            ("htpp://foo/bar", "protocol must be"),
        ] {
            let error = text.parse::<ConfigOriginPattern>().unwrap_err();
            assert!(error.contains(reason), "{text:?}: {error}");
        }
    }

    #[test]
    fn origin_does_not_show_credentials() {
        assert_eq!(
            http("http://user:pass@foo/bar").to_string(),
            "http://foo/bar"
        );
    }

    #[test]
    fn displayed_pattern_parses_back_to_the_same_pattern() {
        for text in ["all", "file:///a%20b/[xy]/*.yaml", "http://foo:8000/**?a=1"] {
            assert_eq!(pattern(text).to_string(), text);
        }
    }
}
