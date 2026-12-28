use std::{collections::HashMap, str::FromStr, sync::LazyLock};

use regex::{Captures, Regex};
use toml::value::{Table, Value};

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
        \$\{([[:word:].]+)(?:\|([[:word:]]+))?(?:(:?-|:?\?)([^}]*))?\}",
    )
    .unwrap()
});

/// Names of the environment variables config may reference: a regex that has to match the whole name.
#[derive(Clone, Debug)]
pub struct EnvNamePattern {
    pattern: String,
    whole_name: Regex,
}

impl EnvNamePattern {
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    fn allows(&self, name: &str) -> bool {
        self.whole_name.is_match(name)
    }
}

impl FromStr for EnvNamePattern {
    type Err = String;

    fn from_str(pattern: &str) -> Result<Self, Self::Err> {
        if pattern.is_empty() {
            Err("pattern is empty".to_string())
        } else {
            // Parsed alone first, so that unbalanced parentheses cannot escape the anchored group.
            Regex::new(pattern)
                .and_then(|_| Regex::new(&format!(r"\A(?:{pattern})\z")))
                .map(|whole_name| Self {
                    pattern: pattern.to_owned(),
                    whole_name,
                })
                .map_err(|error| error.to_string())
        }
    }
}

/// Which environment variables config may reference (`$VAR`, `${VAR}`).
///
/// Set only by the `--enable-interpolation` start option, never from config: in a hosted
/// deployment the pipeline config is not trusted, and interpolation would let it read the
/// process environment into component settings it controls.
///
/// Interpolation runs on the parsed config, and only inside string values. A field name that
/// contains a reference is refused, so neither an environment value nor the default text of
/// `${VAR:-default}` (which the config author writes) can change the config's structure or form a
/// field name: `foo_${UNSET:-bar}` must not become the `foo_bar` key.
#[derive(Clone, Debug, Default)]
pub enum ConfigInterpolation {
    #[default]
    Disabled,
    Allowed(EnvNamePattern),
}

impl ConfigInterpolation {
    pub fn from_flag(allowed: Option<EnvNamePattern>) -> Self {
        allowed.map_or(Self::Disabled, Self::Allowed)
    }

    /// Interpolates environment variables into the string values of `table`, or, when disabled,
    /// refuses any reference to one. A reference to a variable that is not allowed is refused even
    /// if it has a default. `$$` stands for a literal `$` either way, in values and in
    /// field names.
    pub fn apply(&self, table: Table) -> Result<Table, Vec<String>> {
        let refs = match self {
            Self::Disabled => Refs::Refused,
            Self::Allowed(allowed) => Refs::Env {
                allowed,
                vars: process_vars(),
            },
        };
        let mut errors = Vec::new();
        let table = refs.table(table, &mut errors);
        if errors.is_empty() {
            Ok(table)
        } else {
            Err(errors)
        }
    }
}

enum Refs<'a> {
    Refused,
    Env {
        allowed: &'a EnvNamePattern,
        vars: HashMap<String, String>,
    },
}

impl Refs<'_> {
    fn table(&self, table: Table, errors: &mut Vec<String>) -> Table {
        table
            .into_iter()
            .map(|(key, value)| (field_name(&key, errors), self.value(value, errors)))
            .collect()
    }

    fn value(&self, value: Value, errors: &mut Vec<String>) -> Value {
        match value {
            Value::String(text) => self.string(text, errors),
            Value::Array(values) => Value::Array(
                values
                    .into_iter()
                    .map(|value| self.value(value, errors))
                    .collect(),
            ),
            Value::Table(table) => Value::Table(self.table(table, errors)),
            other => other,
        }
    }

    fn string(&self, text: String, errors: &mut Vec<String>) -> Value {
        match self {
            Self::Refused => Value::String(replace_references(&text, |name| {
                errors.push(format!("Env interpolation is disabled. name = {name:?}"));
            })),
            Self::Env { allowed, vars } => {
                let refused = refused_references(&text, allowed);
                if refused.is_empty() {
                    Self::resolve(text, vars, errors)
                } else {
                    errors.extend(refused);
                    Value::String(text)
                }
            }
        }
    }

    fn resolve(text: String, vars: &HashMap<String, String>, errors: &mut Vec<String>) -> Value {
        match TypedReference::parse(&text) {
            Typed::Whole(Ok(reference)) => reference.resolve(&text, vars, errors),
            Typed::Whole(Err(error)) | Typed::Embedded(error) => {
                errors.push(error);
                Value::String(text)
            }
            Typed::None => match interpolate(&text, vars) {
                Ok(interpolated) => Value::String(interpolated),
                Err(errs) => {
                    errors.extend(errs);
                    Value::String(text)
                }
            },
        }
    }
}

/// The type a reference asserts with `${VAR|str}`, `${VAR|num}` or `${VAR|bool}`. Without one, a
/// reference yields a string whatever its value looks like.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnvType {
    Str,
    Num,
    Bool,
}

impl EnvType {
    fn parse(qualifier: &str, name: &str) -> Result<Self, String> {
        match qualifier {
            "str" => Ok(Self::Str),
            "num" => Ok(Self::Num),
            "bool" => Ok(Self::Bool),
            _ => Err(format!(
                "Unknown env type qualifier. name = {name:?}, qualifier = {qualifier:?}"
            )),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Str => "string",
            Self::Num => "number",
            Self::Bool => "bool",
        }
    }

    fn convert(self, text: &str) -> Option<Value> {
        match self {
            Self::Str => Some(Value::String(text.to_owned())),
            Self::Num => text.parse::<i64>().map(Value::Integer).ok().or_else(|| {
                text.parse::<f64>()
                    .ok()
                    .filter(|number| number.is_finite())
                    .map(Value::Float)
            }),
            Self::Bool => match text {
                "true" => Some(Value::Boolean(true)),
                "false" => Some(Value::Boolean(false)),
                _ => None,
            },
        }
    }
}

/// A value that is one typed reference and nothing else.
struct TypedReference {
    name: String,
    ty: EnvType,
    default: Option<String>,
}

enum Typed {
    /// No reference in the value asserts a type.
    None,
    /// The whole value is one reference that asserts a type (or names an unknown one).
    Whole(Result<TypedReference, String>),
    /// A typed reference sits among other text. A qualifier asserts the type of the whole value,
    /// so it is refused there, `str` included.
    Embedded(String),
}

impl TypedReference {
    fn parse(text: &str) -> Typed {
        let typed = ENVIRONMENT_VARIABLE_INTERPOLATION_REGEX
            .captures_iter(text)
            .find_map(|caps| caps.get(3).map(|qualifier| (caps, qualifier.as_str())));
        match typed {
            None => Typed::None,
            Some((caps, qualifier)) => {
                let name = caps.get(2).map_or("", |m| m.as_str());
                if caps.get(0).is_some_and(|m| m.range() == (0..text.len())) {
                    Typed::Whole(EnvType::parse(qualifier, name).map(|ty| {
                        Self {
                            name: name.to_owned(),
                            ty,
                            default: caps
                                .get(4)
                                .filter(|flags| flags.as_str().ends_with('-'))
                                .map(|_| caps.get(5).map_or("", |m| m.as_str()).to_owned()),
                        }
                    }))
                } else {
                    Typed::Embedded(format!(
                        "Env type qualifier needs the value to be only the reference. name = {name:?}"
                    ))
                }
            }
        }
    }

    /// The default is checked against the asserted type even when the variable is set, so a
    /// wrong default fails when the config is written, not when the variable is later unset.
    fn resolve(
        self,
        text: &str,
        vars: &HashMap<String, String>,
        errors: &mut Vec<String>,
    ) -> Value {
        let Self { name, ty, default } = self;
        let default_error = default
            .filter(|default| ty.convert(default).is_none())
            .map(|_| format!("Env default is not a {}. name = {name:?}", ty.label()));
        match (default_error, interpolate(text, vars)) {
            (Some(error), _) => {
                errors.push(error);
                Value::String(text.to_owned())
            }
            (None, Err(errs)) => {
                errors.extend(errs);
                Value::String(text.to_owned())
            }
            (None, Ok(value)) => ty.convert(&value).unwrap_or_else(|| {
                errors.push(format!(
                    "Env value is not a {}. name = {name:?}",
                    ty.label()
                ));
                Value::String(value)
            }),
        }
    }
}

fn refused_references(text: &str, allowed: &EnvNamePattern) -> Vec<String> {
    ENVIRONMENT_VARIABLE_INTERPOLATION_REGEX
        .captures_iter(text)
        .filter_map(|caps| caps.get(1).or_else(|| caps.get(2)))
        .map(|name| name.as_str())
        .filter(|name| !allowed.allows(name))
        .map(|name| format!("Env variable is not allowed. name = {name:?}"))
        .collect()
}

fn field_name(key: &str, errors: &mut Vec<String>) -> String {
    replace_references(key, |name| {
        errors.push(format!(
            "Env interpolation is not allowed in field names. name = {name:?}"
        ));
    })
}

/// Unescapes `$$` and reports, without resolving, every variable reference.
fn replace_references(text: &str, mut on_reference: impl FnMut(&str)) -> String {
    ENVIRONMENT_VARIABLE_INTERPOLATION_REGEX
        .replace_all(text, |caps: &Captures<'_>| {
            match caps.get(1).or_else(|| caps.get(2)) {
                Some(name) => {
                    on_reference(name.as_str());
                    String::new()
                }
                None => "$".to_string(),
            }
        })
        .into_owned()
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
            let flags = caps.get(4).map(|m| m.as_str()).unwrap_or_default();
            let def_or_err = caps.get(5).map(|m| m.as_str()).unwrap_or_default();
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
    use toml::value::{Table, Value};

    use super::{interpolate, ConfigInterpolation, EnvNamePattern};

    fn allowing(pattern: &str) -> ConfigInterpolation {
        ConfigInterpolation::Allowed(pattern.parse().unwrap())
    }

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

    fn table(yaml: &str) -> Table {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn disabled_interpolation_refuses_every_variable_reference() {
        let config = table(
            "a: $FOO\nb: \"x ${BAR}\"\nc: [\"${BAZ:-default}\"]\nd: {e: \"${QUX?required}\"}",
        );
        assert_eq!(
            ConfigInterpolation::Disabled.apply(config),
            Err(vec![
                "Env interpolation is disabled. name = \"FOO\"".to_string(),
                "Env interpolation is disabled. name = \"BAR\"".to_string(),
                "Env interpolation is disabled. name = \"BAZ\"".to_string(),
                "Env interpolation is disabled. name = \"QUX\"".to_string(),
            ])
        );
    }

    #[test]
    fn escaped_dollars_are_unescaped_in_values_and_field_names_in_both_modes() {
        for mode in [ConfigInterpolation::Disabled, allowing(".+")] {
            assert_eq!(
                mode.apply(table("price_$$: \"$$FOO and $ x\"")),
                Ok(table("price_$: \"$FOO and $ x\""))
            );
        }
    }

    #[test]
    fn reference_in_field_name_is_refused_even_when_its_default_would_resolve() {
        for mode in [ConfigInterpolation::Disabled, allowing(".+")] {
            assert_eq!(
                mode.apply(table("foo_${VECTOR_TEST_UNSET_VAR:-bar}: [baz]")),
                Err(vec![
                    "Env interpolation is not allowed in field names. name = \"VECTOR_TEST_UNSET_VAR\""
                        .to_string()
                ])
            );
        }
    }

    #[test]
    fn interpolated_text_stays_inside_its_string_value() {
        assert_eq!(
            allowing(".+").apply(table(
                "a: \"${VECTOR_TEST_UNSET_VAR:-x\\\"\\nfoo: [bar]}\"\nb: \"${VECTOR_TEST_UNSET_VAR:-{c: d}}\""
            )),
            Ok(Table::from_iter([
                ("a".to_string(), Value::String("x\"\nfoo: [bar]".to_string())),
                ("b".to_string(), Value::String("{c: d}".to_string())),
            ]))
        );
    }

    #[test]
    fn unqualified_reference_yields_a_string_whatever_the_value_looks_like() {
        assert_eq!(
            allowing(".+").apply(table(
                "port: ${VECTOR_TEST_UNSET_VAR:-8080}\npassword: \"${VECTOR_TEST_UNSET_VAR:-007}\"\nverify: ${VECTOR_TEST_UNSET_VAR:-true}"
            )),
            Ok(Table::from_iter([
                ("port".to_string(), Value::String("8080".to_string())),
                ("password".to_string(), Value::String("007".to_string())),
                ("verify".to_string(), Value::String("true".to_string())),
            ]))
        );
    }

    #[test]
    fn qualified_reference_yields_its_type_quoted_or_not() {
        assert_eq!(
            allowing(".+").apply(table(
                "port: ${VECTOR_TEST_UNSET_VAR|num:-8080}\nratio: \"${VECTOR_TEST_UNSET_VAR|num:-0.5}\"\nverify: \"${VECTOR_TEST_UNSET_VAR|bool:-false}\""
            )),
            Ok(Table::from_iter([
                ("port".to_string(), Value::Integer(8080)),
                ("ratio".to_string(), Value::Float(0.5)),
                ("verify".to_string(), Value::Boolean(false)),
            ]))
        );
    }

    #[test]
    fn str_qualified_reference_yields_a_string_even_when_it_looks_like_a_number() {
        assert_eq!(
            allowing(".+").apply(table(
                "a: ${VECTOR_TEST_UNSET_VAR|str:-8080}\nb: \"${VECTOR_TEST_UNSET_VAR|str:-true}\""
            )),
            Ok(Table::from_iter([
                ("a".to_string(), Value::String("8080".to_string())),
                ("b".to_string(), Value::String("true".to_string())),
            ]))
        );
    }

    #[test]
    fn qualified_reference_with_error_form_checks_the_value_not_the_message() {
        assert_eq!(
            allowing(".+").apply(table(
                "a: ${VECTOR_TEST_UNSET_VAR|num:?port is required}\nb: ${HOME|num:?not a number}"
            )),
            Err(vec![
                "Non-empty environment variable required in config. name = \"VECTOR_TEST_UNSET_VAR\", error = \"port is required\"".to_string(),
                "Env value is not a number. name = \"HOME\"".to_string(),
            ])
        );
    }

    #[test]
    fn qualified_reference_whose_value_does_not_match_its_type_is_refused() {
        assert_eq!(
            allowing(".+").apply(table("a: ${PATH|num}\nb: ${PATH|bool}")),
            Err(vec![
                "Env value is not a number. name = \"PATH\"".to_string(),
                "Env value is not a bool. name = \"PATH\"".to_string(),
            ])
        );
    }

    #[test]
    fn qualified_reference_whose_default_does_not_match_its_type_is_refused_even_when_set() {
        assert_eq!(
            allowing(".+").apply(table(
                "a: ${PATH|num:-true}\nb: ${VECTOR_TEST_UNSET_VAR|bool:-1}"
            )),
            Err(vec![
                "Env default is not a number. name = \"PATH\"".to_string(),
                "Env default is not a bool. name = \"VECTOR_TEST_UNSET_VAR\"".to_string(),
            ])
        );
    }

    #[test]
    fn qualified_reference_among_other_text_or_with_unknown_type_is_refused() {
        assert_eq!(
            allowing(".+").apply(table(
                "a: \"h:${VECTOR_TEST_UNSET_VAR|num:-1}\"\nb: ${VECTOR_TEST_UNSET_VAR|int:-1}\nc: ${VECTOR_TEST_UNSET_VAR|num:-nan}"
            )),
            Err(vec![
                "Env type qualifier needs the value to be only the reference. name = \"VECTOR_TEST_UNSET_VAR\"".to_string(),
                "Unknown env type qualifier. name = \"VECTOR_TEST_UNSET_VAR\", qualifier = \"int\"".to_string(),
                "Env default is not a number. name = \"VECTOR_TEST_UNSET_VAR\"".to_string(),
            ])
        );
    }

    #[test]
    fn enabled_interpolation_reads_the_process_environment() {
        let path = std::env::var("PATH").expect("PATH must be set for this test");
        assert_eq!(
            allowing(".+").apply(table("p: \"${PATH}\"")),
            Ok(Table::from_iter([("p".to_string(), Value::String(path))]))
        );
    }

    #[test]
    fn env_name_pattern_allows_only_names_it_matches_in_full() {
        let names = [
            "FOO_123",
            "BAR",
            "testFOO_123",
            "testBAR",
            "BAR_2",
            "FOO_",
            "foo_123",
        ];
        for pattern in ["FOO_.+|BAR", "^FOO_.+$|^BAR$"] {
            let allowed = pattern.parse::<EnvNamePattern>().unwrap();
            assert_eq!(
                names
                    .into_iter()
                    .filter(|name| allowed.allows(name))
                    .collect::<Vec<_>>(),
                vec!["FOO_123", "BAR"],
                "{pattern}"
            );
        }
    }

    #[test]
    fn env_name_pattern_that_is_empty_or_not_a_regex_is_refused() {
        assert_eq!(
            "".parse::<EnvNamePattern>().err(),
            Some("pattern is empty".to_string())
        );
        for (pattern, reason) in [
            ("FOO_(", "unclosed group"),
            ("FOO)|(?:.+", "unopened group"),
        ] {
            let error = pattern.parse::<EnvNamePattern>().unwrap_err();
            assert!(error.contains(reason), "{pattern}: {error}");
        }
    }

    #[test]
    fn reference_to_variable_not_allowed_is_refused_whether_set_unset_or_defaulted() {
        assert_eq!(
            allowing("VECTOR_TEST_.+").apply(table(
                "a: \"${VECTOR_TEST_UNSET_VAR:-ok} $PATH\"\nb: ${FOO_UNSET:-bar}\nc: ${FOO_UNSET|num:-1}\nd: $HOSTNAME"
            )),
            Err(vec![
                "Env variable is not allowed. name = \"PATH\"".to_string(),
                "Env variable is not allowed. name = \"FOO_UNSET\"".to_string(),
                "Env variable is not allowed. name = \"FOO_UNSET\"".to_string(),
                "Env variable is not allowed. name = \"HOSTNAME\"".to_string(),
            ])
        );
    }
}
