//! Glue between components and the static protocol head (see the `sph` crate).

use ::sph::SphHandle;
use vector_lib::config::GlobalOptions;

use crate::extra_context::ExtraContext;

/// The running sph's handle; a detached one when `sph` is configured but not served, as when
/// validating a config.
pub(crate) fn handle(
    extra_context: &ExtraContext,
    globals: &GlobalOptions,
) -> crate::Result<SphHandle> {
    match (extra_context.get::<SphHandle>(), &globals.sph) {
        (Some(handle), _) => Ok(handle.clone()),
        (None, Some(config)) => Ok(SphHandle::detached(config.queue_capacity.get())),
        (None, None) => Err("the global `sph` option is not configured".into()),
    }
}
