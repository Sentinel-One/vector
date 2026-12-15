//! Glue between components and the static protocol head (see the `sph` crate).

#[cfg(not(feature = "sph"))]
pub(crate) use self::disabled::{SphServer, TopologyChange};
#[cfg(feature = "sph")]
pub(crate) use self::enabled::{handle, SphServer, TopologyChange};

#[cfg(feature = "sph")]
mod enabled {
    use ::sph::SphHandle;
    pub(crate) use ::sph::{SphServer, TopologyChange};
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
}

/// Stands in for the `sph` crate in builds without it: without the feature the global `sph` option
/// is never set, so the topology never starts a server and none of these values exist.
#[cfg(not(feature = "sph"))]
mod disabled {
    pub(crate) enum SphServer {}

    pub(crate) enum SphHandle {}

    pub(crate) enum TopologyChange {}

    impl SphServer {
        pub(crate) async fn start<Config>(_: &Config) -> Result<Self, &'static str> {
            Err("sph is not built in")
        }

        pub(crate) fn handle(&self) -> SphHandle {
            match *self {}
        }

        pub(crate) async fn stop(self) {
            match self {}
        }
    }

    impl SphHandle {
        pub(crate) fn topology_change(&self) -> TopologyChange {
            match *self {}
        }
    }
}
