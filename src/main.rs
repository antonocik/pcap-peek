use std::collections::BTreeMap;
use std::io::Write;
use std::process::ExitCode;

use pcap_peek::{decode, linktype_name, Capture, Flow};

const USAGE: &str = "\
pcap-peek - read a pcap capture without Wireshark

USAGE:
    pcap-peek <file> [options]

OPTIONS:
    --packets N   list the first N packets (default: summary only)
    --filter P    keep only one protocol: tcp, udp, icmp, arp, ipv6
    --json        print packets as JSON instead of a table
    --limit N     stop after N packets (same as --packets for the listing)

EXAMPLES:
    pcap-peek capture.pcap
    pcap-peek capture.pcap --packets 20 --filter tcp
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let mut file: Option<String> = None;
    let mut list = 0usize;
    let mut filter: Option<String> = None;
    let mut json = false;

    let mut index = 0;
    while index < args.len() {
        let value = |at: usize, flag: &str| -> Result<String, String> {
            args.get(at + 1)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match args[index].as_str() {
            "--packets" | "--limit" => match value(index, "--packets").and_then(|raw| {
                raw.parse()
                    .map_err(|_| "--packets needs a number".to_string())
            }) {
                Ok(count) => {
                    list = count;
                    index += 2;
                }
                Err(message) => return fail(&message),
            },
            "--filter" => match value(index, "--filter") {
                Ok(name) => {
                    filter = Some(name.to_ascii_lowercase());
                    index += 2;
                }
                Err(message) => return fail(&message),
            },
            "--json" => {
                json = true;
                index += 1;
            }
            flag if flag.starts_with("--") => return fail(&format!("unknown option {flag}")),
            path => {
                file = Some(path.to_string());
                index += 1;
            }
        }
    }

    let Some(path) = file else {
        return fail("no capture given");
    };

    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => return fail(&format!("cannot read {path}: {error}")),
    };

    let capture = match pcap_peek::parse(&bytes) {
        Ok(capture) => capture,
        Err(error) => return fail(&format!("{path}: {error}")),
    };

    let flows: Vec<Option<Flow>> = capture
        .packets
        .iter()
        .map(|packet| decode(capture.linktype, &packet.data))
        .collect();

    if json {
        print_json(&path, &capture, &flows, list);
    } else {
        summary(&path, bytes.len(), &capture, &flows);
        if list > 0 {
            println!();
            print_packets(&capture, &flows, list, filter.as_deref());
        }
    }

    ExitCode::SUCCESS
}

fn summary(path: &str, size: usize, capture: &Capture, flows: &[Option<Flow>]) {
    let captured: u64 = capture.packets.iter().map(|p| p.captured_len as u64).sum();
    let on_wire: u64 = capture.packets.iter().map(|p| p.original_len as u64).sum();

    emit(&format!("capture    {path} ({})", human_size(size)));
    emit(&format!(
        "  version    {}.{}",
        capture.version.0, capture.version.1
    ));
    emit(&format!(
        "  timestamps {}",
        if capture.order.is_nano() {
            "nanoseconds"
        } else {
            "microseconds"
        }
    ));
    emit(&format!("  snaplen    {}", capture.snaplen));
    emit(&format!(
        "  linktype   {} ({})",
        linktype_name(capture.linktype),
        capture.linktype
    ));
    emit(&format!(
        "  packets    {} ({} captured, {} on wire)",
        capture.packets.len(),
        human_size(captured as usize),
        human_size(on_wire as usize)
    ));

    let mut protocols: BTreeMap<&str, usize> = BTreeMap::new();
    let mut ports: BTreeMap<u16, usize> = BTreeMap::new();
    for flow in flows.iter().flatten() {
        *protocols.entry(flow.protocol).or_insert(0) += 1;
        if let Some(port) = flow.destination_port {
            *ports.entry(port).or_insert(0) += 1;
        }
    }

    let undecoded = flows.iter().filter(|flow| flow.is_none()).count();
    if !protocols.is_empty() {
        emit("");
        emit("protocols:");
        for (name, count) in &protocols {
            emit(&format!("  {name:<8} {count}"));
        }
        if undecoded > 0 {
            emit(&format!("  {:<8} {}", "other", undecoded));
        }
    }

    if !ports.is_empty() {
        let mut ranked: Vec<(&u16, &usize)> = ports.iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        emit("");
        emit("top destination ports:");
        for (port, count) in ranked.iter().take(5) {
            emit(&format!("  {port:<6} {count}"));
        }
    }
}

fn print_packets(capture: &Capture, flows: &[Option<Flow>], limit: usize, filter: Option<&str>) {
    let mut printed = 0;
    for (packet, flow) in capture.packets.iter().zip(flows) {
        if printed >= limit {
            break;
        }
        let name = flow.as_ref().map(|flow| flow.protocol).unwrap_or("other");
        if let Some(wanted) = filter {
            if !name.eq_ignore_ascii_case(wanted) {
                continue;
            }
        }

        let stamp = format!(
            "{}.{:0width$}",
            packet.seconds,
            packet.fraction,
            width = if capture.order.is_nano() { 9 } else { 6 }
        );

        let body = match flow {
            Some(flow) => format!(
                "{name:<6} {} -> {}  {}",
                endpoint(&flow.source, flow.source_port),
                endpoint(&flow.destination, flow.destination_port),
                flow.detail
            ),
            None => format!("{name:<6} {}", human_size(packet.data.len())),
        };

        emit(&format!(
            "#{:<5} {stamp}  {:>5}/{:<5} {body}",
            packet.index, packet.captured_len, packet.original_len
        ));
        printed += 1;
    }

    if printed == 0 {
        emit("no packet matched");
    }
}

fn print_json(path: &str, capture: &Capture, flows: &[Option<Flow>], limit: usize) {
    let take = if limit == 0 {
        capture.packets.len()
    } else {
        limit
    };
    let rows: Vec<String> = capture
        .packets
        .iter()
        .zip(flows)
        .take(take)
        .map(|(packet, flow)| {
            let stamp = format!(
                "{}.{:0width$}",
                packet.seconds,
                packet.fraction,
                width = if capture.order.is_nano() { 9 } else { 6 }
            );
            match flow {
                Some(flow) => format!(
                    "{{\"index\":{},\"timestamp\":{},\"protocol\":\"{}\",\"source\":\"{}\",\"source_port\":{},\"destination\":\"{}\",\"destination_port\":{},\"detail\":\"{}\",\"captured_len\":{},\"original_len\":{}}}",
                    packet.index,
                    stamp,
                    escape(flow.protocol),
                    escape(&flow.source),
                    flow.source_port.map(|p| p.to_string()).unwrap_or_else(|| "null".to_string()),
                    escape(&flow.destination),
                    flow.destination_port.map(|p| p.to_string()).unwrap_or_else(|| "null".to_string()),
                    escape(&flow.detail),
                    packet.captured_len,
                    packet.original_len
                ),
                None => format!(
                    "{{\"index\":{},\"timestamp\":{},\"protocol\":null,\"captured_len\":{}}}",
                    packet.index, stamp, packet.captured_len
                ),
            }
        })
        .collect();

    emit(&format!(
        "{{\"file\":\"{}\",\"version\":\"{}.{}\",\"linktype\":{},\"packets\":[{}]}}",
        escape(path),
        capture.version.0,
        capture.version.1,
        capture.linktype,
        rows.join(",")
    ));
}

fn endpoint(host: &str, port: Option<u16>) -> String {
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn human_size(bytes: usize) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn fail(message: &str) -> ExitCode {
    eprintln!("pcap-peek: {message}");
    eprintln!("try: pcap-peek --help");
    ExitCode::FAILURE
}

fn emit(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "{text}") {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
}
