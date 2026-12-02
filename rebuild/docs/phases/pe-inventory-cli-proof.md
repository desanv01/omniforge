# Supplied PE inventory command

`python -B infra/native/pe_inventory_cli.py` accepts no arguments and consumes one
binary stdin stream through EOF. It accepts no input paths and performs no file
discovery. The installed interpreter executes this Python wrapper only; supplied
bytes are never loaded or executed. The command uses the delivered passive
`pe_sections.inventory` unchanged. Delivered and sibling parser SHA-256 both equal
`08f3da79d4d12a12bfb82f2dcbe072019bc7b04ec4faaa42bce559c3a8c19542`.

Input is bounded at the parser's 16 MiB; reads request at most 64 KiB and use one
overflow sentinel byte. Exact bytes and fragmented reads are supported; empty,
truncated, oversized or unsupported images refuse. EOF delimits the whole input;
there is no framed trailing-byte discard. The shipped parser allows overlay bytes
within the cap and binds them in the whole-input digest. There is no time deadline
for an unclosed caller stream; operators must provide finite supplied input.

Success returns one deterministic ASCII JSON line, bounded at 128 KiB, containing
the parser's versioned structural metadata and explicit supplied-byte scope,
unverified loader compatibility/authenticity, no safety verdict and no execution.
No section names or original content are returned. Indexed file ranges prove
positions only; RVA geometry is not a loaded mapping. Inherited unsupported cases
include other architectures, small alignment, certificates and legacy auxiliary
tables. This is not loader validation, trust/signature analysis, dynamic analysis,
vulnerability analysis or disassembly. No native tool/backend is invoked.

Invalid arguments/input emit only `pe_inventory_invalid_input` and exit 2.
Read/write/closed-stream failures emit only `pe_inventory_io_failure` and exit 74;
failure of stderr also settles at 74. Success requires complete stdout writing
and flush. Short writes are retried, zero writes refuse. Executable stdout and
stderr use direct descriptors, leaving no buffered output to override the exit
during Python shutdown. Output transport failure may leave an incomplete prefix;
callers must require exit 0 and a complete JSON record before accepting output.

Focused tests use hand-built inert PE32/x86 and PE32+/x86-64 arrays with actual
local executable binary pipes, exact parser-result parity, input and output
bounds, fragmented reads, safe refusals, short/zero/closed stream handling, and
actual already-closed stdout/stderr pipes. No original PE files, target paths,
network, WSL, installation, native execution, shared edits or Git are used.
Actual result and exact final source freeze follow the one focused module run.

On 2 December 2026 the single focused installed-Python run passed **5 tests in
1.260 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/native -p test_pe_inventory_cli.py -v`, with UTF-8 mode.
Both real closed-pipe subprocesses returned 74 without a traceback or shutdown
exit 120. No other module was run. Final three-file SHA-256 hashes are handed to
Main separately; independent review and CI remain Main's gates.
