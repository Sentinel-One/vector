use std::{collections::HashMap, sync::LazyLock};

use regex::{Captures, Regex};

// Environment variable names can have any characters from the Portable Character Set other
// than NUL.  However, for Vector's interpolation, we are closer to what a shell supports which
// is solely of uppercase letters, digits, and the '_' (that is, the `[:word:]` regex class).
// In addition to these characters, we allow `.` as this commonly appears in environment
// variable names when they come from a Java properties file.
//
// https://pubs.opengroup.org/onlinepubs/000095399/basedefs/xbd_chap08.html
pub static ENVIRONMENT_VARIABLE_INTERPOLATION_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        \$\$|
        \$([[:word:].]+)|
        \$\{([[:word:].]+)(?:(:?-|:?\?)([^}]*))?\}",
    )
    .unwrap()
});

/// Whether config text may reference environment variables (`$VAR`, `${VAR}`).
///
/// Set only by the `--enable-interpolation` start option, never from config: in a hosted
/// deployment the pipeline config is not trusted, and interpolation would let it read the
/// process environment (credentials, tokens) into component settings it controls.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConfigInterpolation {
    #[default]
    Disabled,
    Enabled,
}

impl ConfigInterpolation {
    pub const fn from_flag(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    /// Interpolates environment variables into `input`, or, when disabled, rejects any reference
    /// to one. `$$` stands for a literal `$` either way, so config that loads in both modes means
    /// the same thing in both.
    pub fn apply(self, input: &str) -> Result<String, Vec<String>> {
        match self {
            Self::Enabled => interpolate(input, &process_vars()),
            Self::Disabled => reject_references(input),
        }
    }
}

fn process_vars() -> HashMap<String, String> {
    let mut vars = std::env::vars().collect::<HashMap<_, _>>();
    if !vars.contains_key("HOSTNAME") {
        if let Ok(hostname) = crate::get_hostname() {
            vars.insert("HOSTNAME".into(), hostname);
        }
    }
    vars
}

fn reject_references(input: &str) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    let unescaped = ENVIRONMENT_VARIABLE_INTERPOLATION_REGEX
        .replace_all(input, |caps: &Captures<'_>| {
            match caps.get(1).or_else(|| caps.get(2)) {
                Some(name) => {
                    errors.push(format!(
                        "Env interpolation is disabled. name = {:?}",
                        name.as_str()
                    ));
                    String::new()
                }
                None => "$".to_string(),
            }
        })
        .into_owned();
    if errors.is_empty() {
        Ok(unescaped)
    } else {
        Err(errors)
    }
}

/// Result<interpolated config, errors>
///
/// Note this splices variable values into the raw config text before it is parsed, so a value
/// containing a quote and a newline can terminate its scalar and become configuration structure.
/// That is the same shape as the secret-interpolation issue fixed in
/// `config::loading::secret::interpolate`, and it is deliberately *not* guarded here: environment
/// variables are set by whoever deploys Vector, who already authors the config, so no trust
/// boundary is crossed. Values are also legitimately used to inject config fragments rather than
/// single scalars, which the checks applied to secrets would break.
///
/// If a variable source is ever introduced that is not controlled by the config author, this
/// function needs the same treatment `secret::interpolate` received - do not assume the pattern is
/// safe because it appears here.
pub fn interpolate(input: &str, vars: &HashMap<String, String>) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();

    let interpolated = ENVIRONMENT_VARIABLE_INTERPOLATION_REGEX
        .replace_all(input, |caps: &Captures<'_>| {
            let flags = caps.get(3).map(|m| m.as_str()).unwrap_or_default();
            let def_or_err = caps.get(4).map(|m| m.as_str()).unwrap_or_default();
            caps.get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str())
                .map(|name| {
                    let val = vars.get(name).map(|v| v.as_str());
                    match flags {
                        ":-" => match val {
                            Some(v) if !v.is_empty() => v,
                            _ => def_or_err,
                        },
                        "-" => val.unwrap_or(def_or_err),
                        ":?" => match val {
                            Some(v) if !v.is_empty() => v,
                            _ => {
                                errors.push(format!(
                                    "Non-empty environment variable required in config. name = {name:?}, error = {def_or_err:?}",
                                ));
                                ""
                            },
                        }
                        "?" => val.unwrap_or_else(|| {
                            errors.push(format!(
                                "Missing environment variable required in config. name = {name:?}, error = {def_or_err:?}",
                            ));
                            ""
                        }),
                        _ => val.unwrap_or_else(|| {
                            errors.push(format!(
                                "Missing environment variable in config. name = {name:?}",
                            ));
                            ""
                        }),
                    }
                })
                .unwrap_or("$")
                .to_string()
        })
        .into_owned();

    if errors.is_empty() {
        Ok(interpolated)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod test {
    use super::{interpolate, ConfigInterpolation};
    #[test]
    fn interpolation() {
        let vars = vec![
            ("FOO".into(), "dogs".into()),
            ("FOOBAR".into(), "cats".into()),
            // Java commonly uses .s in env var names
            ("FOO.BAR".into(), "turtles".into()),
            ("EMPTY".into(), "".into()),
        ]
        .into_iter()
        .collect();

        assert_eq!("dogs", interpolate("$FOO", &vars).unwrap());
        assert_eq!("dogs", interpolate("${FOO}", &vars).unwrap());
        assert_eq!("cats", interpolate("${FOOBAR}", &vars).unwrap());
        assert_eq!("xcatsy", interpolate("x${FOOBAR}y", &vars).unwrap());
        assert!(interpolate("x$FOOBARy", &vars).is_err());
        assert_eq!("$ x", interpolate("$ x", &vars).unwrap());
        assert_eq!("$FOO", interpolate("$$FOO", &vars).unwrap());
        assert_eq!("dogs=bar", interpolate("$FOO=bar", &vars).unwrap());
        assert!(interpolate("$NOT_FOO", &vars).is_err());
        assert!(interpolate("$NOT-FOO", &vars).is_err());
        assert_eq!("turtles", interpolate("$FOO.BAR", &vars).unwrap());
        assert_eq!("${FOO x", interpolate("${FOO x", &vars).unwrap());
        assert_eq!("${}", interpolate("${}", &vars).unwrap());
        assert_eq!("dogs", interpolate("${FOO:-cats}", &vars).unwrap());
        assert_eq!("dogcats", interpolate("${NOT:-dogcats}", &vars).unwrap());
        assert_eq!(
            "dogs and cats",
            interpolate("${NOT:-dogs and cats}", &vars).unwrap()
        );
        assert_eq!("${:-cats}", interpolate("${:-cats}", &vars).unwrap());
        assert_eq!("", interpolate("${NOT:-}", &vars).unwrap());
        assert_eq!("cats", interpolate("${NOT-cats}", &vars).unwrap());
        assert_eq!("", interpolate("${EMPTY-cats}", &vars).unwrap());
        assert_eq!("dogs", interpolate("${FOO:?error cats}", &vars).unwrap());
        assert_eq!("dogs", interpolate("${FOO?error cats}", &vars).unwrap());
        assert_eq!("", interpolate("${EMPTY?error cats}", &vars).unwrap());
        assert!(interpolate("${NOT:?error cats}", &vars).is_err());
        assert!(interpolate("${NOT?error cats}", &vars).is_err());
        assert!(interpolate("${EMPTY:?error cats}", &vars).is_err());
    }

    #[test]
    fn disabled_interpolation_rejects_every_variable_reference() {
        let input = "a: $FOO\nb: ${BAR}\nc: ${BAZ:-default}\nd: ${QUX?required}";
        assert_eq!(
            ConfigInterpolation::Disabled.apply(input),
            Err(vec![
                "Env interpolation is disabled. name = \"FOO\"".to_string(),
                "Env interpolation is disabled. name = \"BAR\"".to_string(),
                "Env interpolation is disabled. name = \"BAZ\"".to_string(),
                "Env interpolation is disabled. name = \"QUX\"".to_string(),
            ])
        );
    }

    #[test]
    fn disabled_interpolation_unescapes_dollars_and_keeps_text_without_references() {
        assert_eq!(
            ConfigInterpolation::Disabled.apply("a: $$FOO\nb: $ x\nc: ${}\nd: ${FOO x"),
            Ok("a: $FOO\nb: $ x\nc: ${}\nd: ${FOO x".to_string())
        );
    }

    #[test]
    fn enabled_interpolation_reads_the_process_environment() {
        let path = std::env::var("PATH").expect("PATH must be set for this test");
        assert_eq!(
            ConfigInterpolation::Enabled.apply("p: ${PATH}"),
            Ok(format!("p: {path}"))
        );
    }
}
