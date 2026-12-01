# Passive PE section provenance

OF-E8-PE-SECTION-PROVENANCE-A implements a pure `inventory(bytes)` contract.
The caller supplies original immutable bytes; the contract does no acquisition.
The frozen `omniforge.pe-sections.v1` report identifies the whole supplied image
by SHA-256 and length and records machine, format, header geometry, and indexed
section file and declared RVA extents. All ranges are half-open. Empty raw
sections have no file range, even when their unused pointer is nonzero. Names
and original contents are omitted. Refusals use seven fixed codes without input
interpolation.

The format reference is Microsoft's official [PE format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
particularly DOS/PE/COFF headers, optional headers and section tables. The local
profile supports PE32 x86 and PE32+ x86-64, with 1–96 sections and at most 16 MiB
of supplied bytes. It admits power-of-two file alignment from 512 through 65536
and section alignment at least 4096 and at least file alignment. Optional header
length must exactly match its fixed fields plus 0–16 directory declarations.
Header and complete section-table geometry is checked before reading entries.
`SizeOfHeaders` must equal the section-table end rounded up to the admitted
file alignment; the report does not accept a larger aligned declaration.
Nonempty section file ranges must be aligned, bounded, and disjoint from headers
and one another. Checked arithmetic refuses 32-bit extent overflow. Declared
nonempty RVA extents must be aligned, image-bounded and mutually disjoint from
one another and the rounded header extent.

Certificate-bearing images, COFF symbol tables, section relocation/line tables,
other machines, object/ROM files, small-alignment images and optional-header
extensions are unsupported. Other data directories are bounded RVA declarations
only; their contents and section correspondence are not validated. Overlay bytes
and gaps between sections are allowed. Section-table order is preserved by
index, but ascending RVA/raw order and RVA/raw adjacency are unchecked; disjoint
ranges do not establish those properties. Overlay bytes
contribute to the whole-image digest but receive no interpretation. This is a
structural evidence inventory, not complete PE validation, loader compatibility,
signature authenticity, permissions analysis or a safety finding. A reported
file range proves position in the supplied bytes only. No loaded mapping or
original acquisition authenticity is established.

Work is bounded by one SHA-256 pass over the input, at most 16 directory checks,
96 section reads and two sorts of at most 97 intervals. Reports contain only
fixed strings, bounded integers, digest and immutable tuples. The focused suite
uses hand-built inert arrays only, including both formats, the 96-section limit,
all truncated prefixes of a small fixture, malformed geometry, overlapping and
overflowed ranges, empty sections, fixed refusals and content omission. No image
is loaded, executed or disassembled. No native/runtime/DB/network operation,
installation, shared edit or Git operation is part of this proof.

## Execution evidence

The initial focused module run completed 10 tests in 0.039 seconds: nine passed,
one fixture error. Its 96-section fixture placed the first RVA inside its larger
rounded header area and was correctly refused with `PE_OVERLAP`. One bounded
fixture-only correction derives the first RVA and declared image size from the
rounded header area. The implementation was unchanged. A single corrected
focused module verification follows; no broader suite is run.

Corrected verification on 1 December 2026: **10 tests passed in 0.047 seconds**,
exit 0, using the already installed CPython environment and
`python -B -m unittest discover -s tests/contracts/native -p test_pe_sections.py -v`
with UTF-8 mode. Only inert synthetic fixture arrays were admitted. The two runs
above are the original delivery's execution chronology. Exact final three-file hashes are
returned to Main separately, avoiding a self-referential proof hash.

## Header provenance correction

Main's independent review identified acceptance of oversized aligned header
declarations. The correction requires the exact rounded section-table extent,
consistent with Microsoft's [SizeOfHeaders definition](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#optional-header-windows-specific-fields-image-only).
A focused regression for both supported formats keeps section ranges clear of
an enlarged header span, first verifies the correct `(0, 512)` extent, then
requires fixed `PE_HEADER` refusal of a 1024-byte declaration. This isolates the
header claim from the existing overlap checks. Original proof chronology above
is retained; one changed focused module run follows.

Changed focused verification on 1 December 2026: **11 tests passed in 0.038
seconds**, exit 0, using the same installed Python, UTF-8 mode and focused
unittest command recorded above. No other test module or runtime was executed.
