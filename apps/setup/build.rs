use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=DESKOMEGA_SETUP_PAYLOAD_DIR");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    let generated = out.join("payload.rs");
    if env::var_os("CARGO_FEATURE_EMBEDDED_PAYLOAD").is_none() {
        fs::write(&generated, "pub static PAYLOAD: &[(&str, &[u8])] = &[];\n")
            .expect("write empty payload table");
        return;
    }

    let root = PathBuf::from(
        env::var_os("DESKOMEGA_SETUP_PAYLOAD_DIR")
            .expect("DESKOMEGA_SETUP_PAYLOAD_DIR is required for embedded-payload"),
    );
    let files = [
        "deskomega.exe",
        "agent.exe",
        "viewer.exe",
        "system_service.exe",
        "config/agent-arguments.example.txt",
        "config/README.md",
        "config/service-policy.example.txt",
        "config/viewer-connect.example.txt",
    ];
    let mut source = String::from("pub static PAYLOAD: &[(&str, &[u8])] = &[\n");
    for name in files {
        let path = root.join(name);
        if !path.is_file() {
            panic!("installer payload file is missing: {}", path.display());
        }
        println!("cargo:rerun-if-changed={}", path.display());
        source.push_str(&format!(
            "    ({name:?}, include_bytes!({path:?}) as &[u8]),\n",
            path = path.canonicalize().expect("canonical payload path")
        ));
    }
    source.push_str("];\n");
    fs::write(generated, source).expect("write embedded payload table");
}
