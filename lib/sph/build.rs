fn main() {
    let proto = "../../proto/observo/sph/v1/sph.proto";
    println!("cargo:rerun-if-changed={proto}");
    tonic_build::configure()
        .build_client(true)
        .build_server(true)
        .extern_path(".opentelemetry.proto", "::opentelemetry_proto::proto")
        .compile(
            &[proto],
            &[
                "../../proto",
                "../opentelemetry-proto/src/proto/opentelemetry-proto",
            ],
        )
        .expect("could not compile sph.proto");
}
