use std::path::Path;

use vector_lib::configurable::Configurable;

/// Compares `T`'s generated schema with the snapshot at `snapshot_path` (relative to the crate
/// root). Run with `UPDATE_CONFIG_SCHEMA_SNAPSHOTS=1` to rewrite the snapshot after an
/// intentional schema change.
pub fn assert_config_schema_snapshot<T: Configurable + 'static>(snapshot_path: &str) {
    vector_config::schema::snapshot::assert_config_schema_snapshot::<T>(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join(snapshot_path),
    );
}
