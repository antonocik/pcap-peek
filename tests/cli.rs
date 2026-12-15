use std::path::PathBuf;
use std::process::Command;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pcap-peek"))
}

fn run(args: &[&str]) -> (String, String, i32) {
    let output = Command::new(binary()).args(args).output().expect("runs");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

/// One Ethernet + IPv4 + TCP frame carrying the given ports.
fn tcp_frame(source_port: u16, destination_port: u16, flags: u8) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 20 + 20];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&[10, 0, 0, 1]);
    frame[30..34].copy_from_slice(&[10, 0, 0, 2]);
    frame[34..36].copy_from_slice(&source_port.to_be_bytes());
    frame[36..38].copy_from_slice(&destination_port.to_be_bytes());
    frame[46] = 0x50;
    frame[47] = flags;
    frame
}

fn write_capture(name: &str, frames: &[Vec<u8>]) -> PathBuf {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // little-endian, microseconds
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&0i32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&65535u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for (index, frame) in frames.iter().enumerate() {
        bytes.extend_from_slice(&(1_700_000_000u32 + index as u32).to_le_bytes());
        bytes.extend_from_slice(&500_000u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
    }
    let path = std::env::temp_dir().join(format!("pcap-peek-test-{name}.pcap"));
    std::fs::write(&path, bytes).expect("write capture");
    path
}

#[test]
fn summarises_a_capture() {
    let path = write_capture(
        "summary",
        &[
            tcp_frame(51000, 443, 0x02),
            tcp_frame(51000, 443, 0x10),
            tcp_frame(51000, 80, 0x18),
        ],
    );
    let (stdout, _, code) = run(&[path.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("linktype   Ethernet (1)"), "got: {stdout}");
    assert!(stdout.contains("packets    3"), "got: {stdout}");
    assert!(stdout.contains("TCP      3"), "got: {stdout}");
    assert!(stdout.contains("443"), "got: {stdout}");
    std::fs::remove_file(path).ok();
}

#[test]
fn lists_packets_with_flows() {
    let path = write_capture("list", &[tcp_frame(51000, 443, 0x02)]);
    let (stdout, _, code) = run(&[path.to_str().unwrap(), "--packets", "5"]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains("10.0.0.1:51000 -> 10.0.0.2:443"),
        "got: {stdout}"
    );
    assert!(stdout.contains("flags [S]"), "got: {stdout}");
    assert!(stdout.contains("1700000000.500000"), "got: {stdout}");
    std::fs::remove_file(path).ok();
}

#[test]
fn filters_by_protocol() {
    let path = write_capture(
        "filter",
        &[tcp_frame(1234, 80, 0x02), tcp_frame(1235, 80, 0x10)],
    );
    let (stdout, _, code) = run(&[path.to_str().unwrap(), "--packets", "5", "--filter", "udp"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("no packet matched"), "got: {stdout}");
    std::fs::remove_file(path).ok();
}

#[test]
fn prints_json() {
    let path = write_capture("json", &[tcp_frame(51000, 443, 0x02)]);
    let (stdout, _, code) = run(&[path.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0);
    assert!(stdout.trim().starts_with('{'), "got: {stdout}");
    assert!(stdout.contains("\"protocol\":\"TCP\""));
    assert!(stdout.contains("\"destination_port\":443"));
    assert!(stdout.trim().ends_with('}'));
    std::fs::remove_file(path).ok();
}

#[test]
fn pcapng_is_rejected_with_a_hint() {
    let path = std::env::temp_dir().join("pcap-peek-test-ng.pcapng");
    std::fs::write(&path, [0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0]).expect("write");
    let (_, stderr, code) = run(&[path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("pcapng"), "got: {stderr}");
    std::fs::remove_file(path).ok();
}

#[test]
fn a_random_file_is_not_a_capture() {
    let path = std::env::temp_dir().join("pcap-peek-test-junk.pcap");
    std::fs::write(&path, b"this is not a capture at all").expect("write");
    let (_, stderr, code) = run(&[path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("magic"), "got: {stderr}");
    std::fs::remove_file(path).ok();
}
