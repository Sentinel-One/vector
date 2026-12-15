//This file is NOT part of the open-source components licensed under the Mozilla Public License, v. 2.0 (MPL-2.0).
//Proprietary and Confidential – © 2025 Observo Inc.
//Unauthorized copying, modification, distribution, or disclosure of this file, via any medium, is strictly prohibited.
//This file is distributed separately and is not subject to the terms of the MPL-2.0.

// Generates the tonic client for control-agent's `Beam` service (proto/beam.proto). Server code
// is only generated for tests (feature `test-server`), so it never reaches a production build.
fn main() {
    let proto = "proto/beam.proto";
    println!("cargo:rerun-if-changed={proto}");
    let mut prost_build = prost_build::Config::new();
    prost_build.bytes([".observo.beam.v1"]);
    tonic_build::configure()
        .build_client(true)
        .build_server(std::env::var_os("CARGO_FEATURE_TEST_SERVER").is_some())
        .protoc_arg("--experimental_allow_proto3_optional")
        // Do not rely on protoc's bundled well-known types: CI's protoc has none, so they come
        // from the repo's vendored copy, as in the root build.rs.
        .compile_with_config(
            prost_build,
            &[proto],
            &["proto", "../../../proto/third-party"],
        )
        .expect("could not compile beam.proto");
}
