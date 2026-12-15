# pcap-peek

[![CI](https://github.com/antonocik/pcap-peek/actions/workflows/ci.yml/badge.svg)](https://github.com/antonocik/pcap-peek/actions/workflows/ci.yml)

Read a pcap capture from the terminal: the global header, a per-packet view, and a
summary of what is actually inside — no Wireshark, no dependencies.

```
$ pcap-peek demo.pcap --packets 5
capture    demo.pcap (451 B)
  version    2.4
  timestamps microseconds
  snaplen    65535
  linktype   Ethernet (1)
  packets    5 (347 B captured, 347 B on wire)

protocols:
  TCP      5

top destination ports:
  443    4
  51000  1

#0     1734300000.250000     54/54    TCP    10.0.0.1:51000 -> 93.184.216.34:443  flags [S] seq 0 len 0
#1     1734300001.250000     54/54    TCP    10.0.0.1:51000 -> 93.184.216.34:443  flags [SA] seq 0 len 0
#2     1734300002.250000     94/94    TCP    10.0.0.1:51000 -> 93.184.216.34:443  flags [A] seq 0 len 40
```

## Install

```bash
cargo build --release
./target/release/pcap-peek --help
```

## Usage

```bash
pcap-peek capture.pcap                      # summary only
pcap-peek capture.pcap --packets 20         # first 20 packets, decoded
pcap-peek capture.pcap --packets 50 --filter tcp
pcap-peek capture.pcap --json | jq '.packets[].protocol'
```

| Flag | Meaning |
| :--- | :--- |
| `--packets N` | list the first N packets (alias: `--limit`) |
| `--filter P` | keep one protocol: `tcp`, `udp`, `icmp`, `arp`, `ipv6` |
| `--json` | one JSON object, packets as an array |

## What it reads

- **pcap global header**, both byte orders, microsecond and nanosecond variants.
- **Packet headers**: timestamp, captured length, original length. A capture cut
  mid-packet still parses; the truncated packet is kept with the bytes that exist.
- **Ethernet** with stacked 802.1Q VLAN tags, then IPv4 or IPv6.
- **TCP** (ports, sequence, flags, payload length), **UDP** (ports, length),
  **ICMP** (type name), **ARP** (opcode, addresses).
- **Summary**: packet count, captured vs on-wire bytes, protocol counts, and the
  five busiest destination ports.

## What it does not do

- **No pcapng.** It detects the magic number and tells you to export as pcap, rather
  than silently printing nothing.
- **No reassembly.** Each packet is decoded on its own, so a payload split across
  segments is not stitched back together.
- **No decryption and no payload parsing.** TLS stays TLS; HTTP bodies are just
  bytes.
- **No IPv6 extension headers.** A packet with a hop-by-hop or fragment header will
  report `next header 0` and stop there.
- **Only Ethernet and raw IP link types.** 802.11 and Linux cooked captures are
  named in the header but not decoded.

## Layout

```
src/lib.rs    capture parsing, layer decoding, address formatting
src/main.rs   summary, packet table, JSON output
tests/cli.rs  writes real capture files and runs the built binary on them
```

## Tests

```bash
cargo test
```

22 tests. The library builds frames byte by byte — Ethernet, IPv4, TCP, UDP, ARP,
IPv6, VLAN-tagged — so decoding is checked against known offsets rather than against
a fixture nobody can read. Also covered: both byte orders, nanosecond captures,
pcapng rejection, truncated input, and short frames that must not panic.

## License

MIT.
