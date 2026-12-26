# Workbench document research

Select up to 32 committed originals in the current case, totaling at most 8 MiB. Every selected origin counts separately, even when two files share identical bytes. The index is a derived copy. Rebuilding leaves originals and notes unchanged. No source is fetched, rendered or sent to a provider.

## What the results mean

- **ID** matches a complete canonical association or source UUID. It identifies an origin, including a document with no readable text.
- **Exact** finds case-sensitive UTF-8 text, including overlapping occurrences. It preserves spaces, quotes, line endings and Unicode spelling. It can cross an internal passage boundary within the same page or CSV record. More than 1,000 literal occurrences requires a narrower query.
- **Full text** uses PostgreSQL's simple dictionary and plain query terms. All terms must occur in a single indexed passage. The result cites that passage. Rank uses cover density with normalization 32, rounded to millionths. Ties use stable passage order. Punctuation, case and terms split across passages can yield different results from exact lookup.

Queries are limited to 256 UTF-8 bytes. Results show at most 50 hits per page. Keep the same generation and query while paging. A changed generation requires a fresh search. If no matching index exists, a fresh authorized selection can supply exact lookup. The response identifies this fallback and the method actually used. A missing grant never triggers a search of previous content.

## Reading the location

UTF-8 text, Markdown and CSV use original byte positions. The start is included and the end excluded. Text positions count Unicode code points. Markdown stays literal. CSV rows are numbered from one and quoted fields may span lines. CSV preserves original quotes and separators. Files with more than 262,144 commas, malformed records or unsupported control characters receive explicit coverage statuses. The extraction budget is 8 MiB of text and 16,384 passages, each at most 1,536 bytes. An over-budget document contributes no partial prefix.

For PDFs, the optional pinned pypdf 7.4.2 reader returns page-local extracted text. Page numbers start at one. The original digest identifies the supplied file. A passage digest identifies the extracted UTF-8 excerpt. The result has no original byte range and cannot be saved as an original-byte citation. Verify it on the page before relying on reading order or layout. Blank or possibly scanned pages and unreadable pages are listed separately. No OCR, encrypted-document unlocking or embedded-file extraction is performed.

The PDF reader runs in a separate Python interpreter on supported Windows x64 and Linux hosts. It must establish a 256 MiB memory bound and four seconds of CPU time before reading input. The caller allows at most five seconds per process and a shared 15-second budget for PDF workers in one selection. A missing reader, unsupported host, failed resource guard or document over 100 pages leaves explicit coverage information. Resource limits do not certify hostile inputs as safe.

## Rebuilding and recovery

The caller supplies verified original bytes, current workspace generation and a live permission check. The data layer checks the workspace, case revision, owner, grant generation and exact origin metadata before ranking. It locks the eligible scope for ranking and checks again before release. The caller rechecks before displaying delayed responses.

Rebuilding writes a separate generation, checks the persisted rows, hashes and original byte ranges, then switches the active generation in the same transaction. Cancellation rolls back the attempted switch. If access changed, do not reuse a cached result or generation. Rebuild under the new authorization after restoring an installation. The portable case contains the originals, independent of this disposable index.
