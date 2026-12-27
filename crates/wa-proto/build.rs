use std::path::PathBuf;

fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path()
        .expect("failed to locate vendored protoc binary");
    // SAFETY: build.rs is single-threaded before invoking prost-build.
    unsafe {
        std::env::set_var("PROTOC", protoc);
    }

    let proto_files = [
        "proto/wa6.proto",
        "proto/cert.proto",
        "proto/adv.proto",
        "proto/e2e.proto",
        "proto/syncd.proto",
    ];
    for p in &proto_files {
        println!("cargo:rerun-if-changed={p}");
    }

    let mut config = prost_build::Config::new();
    config.bytes([".wa.e2e", ".wa.wa6", ".wa.cert", ".wa.adv", ".wa.syncd"]);
    config
        .compile_protos(&proto_files, &[PathBuf::from("proto")])
        .expect("failed to compile WhatsApp protobuf schemas");
}
