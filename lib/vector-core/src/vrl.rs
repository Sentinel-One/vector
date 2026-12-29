use lookup::{owned_value_path, OwnedTargetPath};
use vrl::compiler::{
    compile_with_state, CompilationResult, CompileConfig, EnvNamePattern, Function, TypeState,
};
use vrl::diagnostic::DiagnosticList;

/// Compiles a VRL program
/// Vector metadata is set to read-only to prevent it from being mutated
///
/// `envp` are the environment variables the program may read, none if `None`. Take them from
/// the component's context, so that whoever starts Vector controls them.
///
/// # Errors
/// If the program fails to compile, a `DiagnosticList` of errors is returned
pub fn compile_vrl(
    source: &str,
    fns: &[Box<dyn Function>],
    state: &TypeState,
    mut config: CompileConfig,
    envp: Option<&EnvNamePattern>,
) -> Result<CompilationResult, DiagnosticList> {
    // Prevent mutating anything under the "vector" path in metadata.
    //
    // This path is used to differentiate between log namespaces. It also contains
    // metadata that transforms / sinks may rely on, so setting it to read-only
    // prevents users from potentially breaking behavior relying on it.
    config.set_read_only_path(OwnedTargetPath::metadata(owned_value_path!("vector")), true);

    if let Some(envp) = envp {
        config.set_custom(envp.clone());
    }

    compile_with_state(source, fns, state, config)
}
