# Supplied classic PCAP observation

`observe(bytes)` parses one immutable supplied classic PCAP capture without paths,
tools or live capture. Format reference: [PCAP Capture File Format, IETF draft
05](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-05.html), a pinned work
in progress, file header and packet record sections. This profile supports 2.4,
both byte orders and both microsecond/nanosecond magic variants, with exact
unflagged Ethernet link type 1. Headers are 24 bytes and records have 16-byte
headers. Historical reserved values are retained but never interpreted as time
offsets. Extra link/FCS flags and other link types refuse as unsupported.

The versioned immutable result binds whole-original SHA-256 and length, file
header declarations and the complete verified packet prefix. Zero-based indices,
exact half-open record/data ranges and exact integer timestamp parts/nanoseconds
identify supplied bytes. Timestamp authenticity is unverified. No float time,
ambient clock, ordering assumption or inferred arrival time is used. Ethernet
inspection reads only the type/length field after verifying 14 captured bytes.
It exposes EtherType and its exact range, never MACs or bodies. Short link headers
are unknown; 802.3 length frames are explicitly unsupported for further metadata,
and the type/length gap is unknown. VLAN inner types, FCS, network/transport
headers, streams, payloads, checksums and protocol meanings are not decoded.

Limits: 16 MiB supplied bytes, 4096 packets and 65535 captured bytes/snaplen.
Original wire length remains a bounded uint32 declaration; no original-length
allocation occurs. Bad fractional time, captured length beyond snaplen or original
length, and zero snaplen yield invalid structural status. Capture-shortened records
(captured less than original) are distinct from a truncated PCAP container. Empty
classic captures parse with zero records; an empty input is truncated. Unsupported
version/link/magic/limits and truncated file/record/data states are explicit fixed
outcomes. Partial receipts retain only fully bounded records and carry stop offset,
next index and fixed reason; incomplete final bytes receive no packet metadata.
Source coverage stays unknown even when every supplied record parses. Parsing
establishes no detection verdict, traffic completeness, acquisition authenticity,
evidence authority or safe/malicious classification.

Type/size refusals use fixed `pcap_input_refused` with no original diagnostics.
Only bounded numeric metadata and fixed strings leave the parser. Frozen tuples
and detached metadata prevent later input/result mutations. Work is one input hash
plus a bounded sequential record walk; no external parser/dependency is installed.
This is E9.3 deterministic raw-reference coverage only. PCAPNG, live tool adapters,
protocol/detection use, source authority and corresponding runtime gates remain
follow-ons. No existing data, target, external binary, DB/network or Git operation
is involved. Synthetic tests use inert zero-body Ethernet envelopes and an invented
private marker solely to prove content omission; nothing is transmitted.

Focused tests cover four format variants, exact indices/ranges/hash/time, every
prefix of a small fixture, partial record retention, capture shortening, unknown
link metadata, unsupported/invalid geometry, reserved fields, bounds, empty
captures, immutability and forbidden operation guards. Actual run follows.

On 8 December 2026 the single focused installed-Python run passed **5 tests in
0.053 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/detection -p test_pcap_observation.py -v`, with UTF-8 mode.
No other module or runtime was run. Exact final three-file SHA-256 hashes are
reported to Main separately; independent review/CI/integration remain open.
