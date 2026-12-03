use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn haruka_dns_binary_bootstraps_data_dir_and_serves_health_and_auth_status() {
    let dir = tempfile::tempdir().unwrap();

    // Pick a free loopback port for --api-listen
    let api_addr: SocketAddr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    // Pre-seed a minimal valid custom config.yaml with a loopback ephemeral UDP listener
    let config_path = dir.path().join("config.yaml");
    let cfg_yaml = r#"version: 1
mode: custom
listeners:
  - id: udp_smoke
    protocol: udp
    listen: 127.0.0.1:0
    enabled: true
    pipeline: main
pipelines:
  main:
    nodes:
      - id: entry
        type: entry
      - id: acc
        type: accept
    edges:
      - id: e1
        source: entry
        source_handle: next
        target: acc
"#;
    std::fs::write(&config_path, cfg_yaml).unwrap();

    let bin = env!("CARGO_BIN_EXE_haruka-dns");
    let child = Command::new(bin)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--config")
        .arg(&config_path)
        .arg("--api-listen")
        .arg(api_addr.to_string())
        .arg("--log-level")
        .arg("warn")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn haruka-dns binary");

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut guard = ChildGuard(child);

    // Poll /api/v1/health up to 5 seconds
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut health_ok = false;
    while Instant::now() < deadline {
        if let Some(status) = guard.0.try_wait().unwrap() {
            let mut err_out = String::new();
            if let Some(mut stderr) = guard.0.stderr.take() {
                let _ = stderr.read_to_string(&mut err_out);
            }
            panic!("haruka-dns exited prematurely with {status}: {err_out}");
        }
        if let Ok(mut stream) = TcpStream::connect(api_addr) {
            let req = format!(
                "GET /api/v1/health HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut resp = String::new();
                if stream.read_to_string(&mut resp).is_ok()
                    && resp.contains("200 OK")
                    && resp.contains("\"ok\"")
                {
                    health_ok = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(health_ok, "haruka-dns /api/v1/health did not respond 200 OK within 5s");

    // Verify /api/v1/auth/status also responds 200 OK and auth.json was bootstrapped
    let mut stream = TcpStream::connect(api_addr).unwrap();
    let req = format!(
        "GET /api/v1/auth/status HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("200 OK"));
    assert!(resp.contains("\"initialized\":false"));
    assert!(dir.path().join("auth.json").exists());
}
