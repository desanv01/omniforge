# Isolated Ollama local chat wire seam

OF-E2-OLLAMA-LOCAL-CHAT-A, 3 December 2026. Prepared source/fake proof for independent review. This is an E2.1 starting slice, with no provider promotion, application integration or actual local inference acceptance.

## Exact scope and shipped compatibility gap

Only three new files are owned: `adapters/models/ollama_local.py`, `tests/contracts/providers/test_ollama_local.py`, and this proof. No existing DeepSeek, checkpoint, contract, app, SDK, dependency, configuration or workflow source changed.

The shipped `Profile` requires a `CredentialRef`; `Transport.complete` takes a secret. The actual answer loop validates the exact DeepSeek endpoint, retrieves a secret and consumes its existing call-ID/string-argument transcript shape. A credential-free local engine cannot honestly implement that contract through a dummy remote credential. This slice therefore exposes a separate **private fixed wire seam**, `complete_local_chat`, with no attempt to plug it into the shipped answer loop. The existing default remains unchanged. Native object arguments and name-based tool replies are retained, with no invented mapping of range/citation authority or synthetic remote tool IDs.

Observed unchanged dependency SHA256 pins:

| File | SHA256 |
| --- | --- |
| adapters/models/contracts.py | 99dc239b9e4f447c1dffcdf0dc20e3fb6df924d3c4e21a9f3411babe874e1a50 |
| adapters/models/deepseek.py | e77ea3348897bd8595d5377bb0aa13f7120b2395f992590aeaa34b00d41f7823 |
| services/api/providers/answer.py | 1eb2a1fcb0cfb27f39b4398e54bfe5d5129f08acaadf7eddbb0540b481766f3b |
| services/api/providers/settled_round_restart.py | 610900e08918708dafcf361b2f968273940cf842810fab7f7207ee19463fbe8e |
| packages/contracts/investigation/evidence_tools.py | 7aeed2f901388ba7c6d09338e053f26df5d2cb1f875049eb02e1b3198f5a8597 |

## Primary source observations and candidate identity

Ollama's [chat API](https://docs.ollama.com/api/chat) documents native POST `/api/chat`, message history, optional tools, nonstreaming requests, thinking control and engine-reported evaluation counts. Its [published API schema](https://docs.ollama.com/api/chat.md) describes function arguments as objects. The [tool-calling guide](https://docs.ollama.com/capabilities/tool-calling) demonstrates native tool-name replies. These are protocol observations, not proof that this exact candidate/engine combination supports them correctly.

The official [qwen3:4b listing](https://ollama.com/library/qwen3:4b) identifies Q4_K_M and display prefix `359d7dd4bcda`. Main separately recorded one bounded official registry manifest observation: 200, zero redirects, 859 bytes; manifest SHA256 `359d7dd4bcdab3d86b87d73ac27966f4dbb9f5efdfcc75d34a8764a09474fae7`, model-layer SHA256 `3e4cb14174460404e7a233e531675303b2fbf7749c02f91864fe311ab6344e4f`, declared model-layer size2497280480 bytes and total config/layers2497293931 bytes. This worker read that supplied metadata receipt, not the layers. The profile now requires the exact full candidate manifest and model-layer digests, rather than accepting a prefix or any other same-prefix identity. No downloaded/installed model or admitted engine is inferred from public manifest metadata.

The fixed context/output controls follow the documented [model parameters](https://docs.ollama.com/modelfile). The official [Ollama API types](https://github.com/ollama/ollama/blob/main/api/types.go) expose runner options `num_gpu` and `num_thread`. Those moving primary sources do not pin an installed engine; exact version/binary and option behavior must be independently admitted before any real use.

## Bounded private contract

`LocalChatProfile` is closed, frozen and credential-free: exact candidate tag/quantization/digests, full engine binary SHA256 and explicit version, fixed4096 context and4 CPU threads. Profiles carry metadata declarations only. Required `observe_profile` must freshly verify the exact externally admitted engine, manifest, model bytes, configuration/capabilities and private no-egress scope before dispatch and again before releasing content. Missing/nonboolean/failed observation refuses. A detached copy prevents callback mutation of the captured request/profile. An engine digest or a `True` fake callback is not actual installed-artifact evidence.

The only output request is immutable data: POST to literal127.0.0.1, port11434, exact `/api/chat`, only JSON Content-Type, positive bounded timeout and response cap65536. There is **no HTTP implementation, socket client, endpoint argument, URL resolver, SDK, ambient config/env lookup, credential lookup, command, pull, fallback or retry** in this module. `post(request)` is an explicitly trusted owner-injected port; the included tests use only a fake. A future actual fixed-loopback implementation must prove it honors every destination/header/timeout/read-limit field, refuses redirects/proxies/cloud/other authorities, closes resources and respects current cancellation/deadline. Arbitrary caller transport is not a production capability established here.

The emitted body fixes streamfalse, thinkfalse, keep_alive0, num_gpu0, num_thread4, num_ctx4096, temperature0 and seed0. Requested prediction is min(512, supplied app output allowance). CPU/unload options express intent only: they are not proof of CPU placement, no-egress, deterministic generation or physical unloading.

The actual shipped `Budget`, `Usage` and `Measurement` are reused. Preparation reserves serialized ASCII wire bytes+1024 as input and the requested output maximum, matching the app's conservative byte-reservation convention. It rejects a reservation that exceeds supplied input budget or, together with requested output, the fixed context bound. This is deliberately conservative and **not a tokenizer/template-fit guarantee**. Reported context/output overruns and engine length termination fail closed while retaining reported usage and conservative charges. Actual original prompt preservation/no truncation and fit still require local tokenizer/template/runtime proof.

Each invocation makes at most one POST-port attempt and reports at most one dispatch attempt. It does not own an operation's total counter, original absolute deadline, cancellation, concurrent admission, retries or settled checkpoint. The trusted future app adapter must apply those existing operation semantics explicitly; this wire slice cannot supply them by resetting a per-call budget. Timeout bounds constrain the data request, not an untrusted callback's wall time or physical process cleanup.

JSON capture permits only exact plain trees, with depth16,4096 nodes, aggregate string/key bytes65536, bounded object/list counts and final wire cap. No arbitrary mapping/copy/equality hooks are needed. Message count is capped64, with fixed native roles, no images or arbitrary extra fields. System/user/evidence/tool text is copied as data without normalization or prompt substitution. Native assistant proposals and ordered tool-name replies are checked for closed, resolved history. The seam does not reinterpret JSON content as trusted application objects.

Only explicitly selected `read_evidence_range`, `list_case_artifacts` and `search_case` schemas are exposed, sourced from the shipped typed evidence contract. `inspect_run`, shell/commands and arbitrary schema injection are unavailable. At most16 function proposals and4096 argument bytes each are allowed. Native arguments must be objects and pass the existing closed typed validator. These typed range proposals identify an association; the existing P03 provider tool uses an admitted location ID instead. There is **no implicit association-to-location conversion**. Selecting tools here admits their schema only, never their execution, case selection, bytes or citations. Tool-byte usage remains zero because this module executes none. Candidate matches remain candidate text; no seen-ID set or citation result is created.

Only one bounded completed JSON response is accepted, with exact model, assistant role, known completion reason, closed metadata and no thinking/images/streamed chunks. Duplicate keys, NDJSON, malformed/native argument strings, oversized messages, new fields/features/reasons and invalid counts fail closed. Empty/absent count reports remain unknown, independently per measurement. Valid engine counts remain known only as engine reports, with no independent metering/pricing assertion. Charges keep max(reservation, reported count). A post-dispatch authority or schema failure retains captured usage; malformed unreadable/failed transport usage remains unknown. Unsupported endpoint statuses404/405/501 return `unsupported`; redirect/other failures return fixed unavailable, timeouts fixed timeout. No arbitrary callback/provider diagnostics are returned. Content-bearing request/response/result fields are hidden from repr.

## Actual focused evidence

Existing interpreter, sibling checkout:

```text
python.exe -B -m unittest tests.contracts.providers.test_ollama_local
```

Final focused result: **14 tests, 0.208 seconds, OK**, exit0. Earlier passes are preserved: initial private wire suite14/0.096s; exact candidate identity update14/0.130s; small-context/report-limit checks14/0.103s. Final input-copy aggregate bound added its regression before the final run. No failing test run occurred. Each rerun followed a concrete source/test change; no unchanged broad suite or existing provider runtime tests were repeated because existing source remained untouched.

The suite covers exact fixed request/header/options and absence of credential injection; unchanged system/user/evidence/native tool history; actual fresh closed tool schemas; object-valued arguments without execution; full candidate identity/custom endpoint rejection; absent/revoked/nonboolean observations; detached-profile/caller-message mutation; after-dispatch revocation hiding content while preserving reported usage; unknown/partial usage; reported/request/context overruns and length termination; one-attempt timeout/forged provider error/status behavior; duplicate/nonfinite/NDJSON/oversize/parser rejection; malformed/unrequested/overlong/too-many tools; thinking/images/new reason/model rejection; hostile mapping subclasses and input/timeout/aggregate bounds. All ports are fakes. No layer bytes, engine install, local API/model/provider HTTP, Docker, WSL, PostgreSQL/DB, credential, service, framework install, lock mutation or Git action occurred. Read-only official documentation browsing and Main-supplied public metadata are separate from local runtime execution.

## Remaining E2 gates

### Independent P2 correction: allocation before string bound

The original freeze/history above is preserved. Its source SHA256 was `cfa4c2c71cdca13522405a63bca27289045e8a9f238086dbb07a490d9501f905`, test SHA256 `222ecbacd39cf02d89f298ffa539af0448953b51cc23147fe122591b975b1cb8`, and proof SHA256 `3dce9043f8b2664e85f4a181fb39b62e8e6348da77b0386a5d170b5c746129a2`. Independent review found that string capture called UTF-8 encode before enforcing the aggregate remainder, permitting a large temporary allocation from an already supplied oversized exact string.

The corrected `_utf8_size` first requires code-point length no greater than the remaining byte allowance. It then encodes that bounded string and checks exact UTF-8 size against the same remainder. The temporary encoded buffer is bounded by four times the remainder (at most262144 bytes); a string exceeding the conservative code-point bound is never encoded. Both scalar strings and dictionary keys use this guard. No authentication, transport, usage, tool, profile, provenance or existing-source behavior is otherwise changed.

One small focused regression supplies only three surrogate code points with two bytes remaining, for values and keys. An exact plain `ValueError`, rather than `UnicodeEncodeError`, proves first rejection occurs before encoding. It also checks a one-code-point three-byte string fails the exact byte check with two remaining, while a two-byte boundary string succeeds and exhausts the aggregate allowance. No huge input or allocation is needed. Corrected focused module result: **15 tests, 0.144 seconds, OK**, exit0, same existing-interpreter command above. This is the only delta test run; prior14-test evidence is retained. No engine/HTTP/model/network/DB/Docker/WSL/credential/install/Git operation occurred. Corrected three-file hashes are reported separately to Main; all prior actual-runtime and compatibility limits remain.

Main owns independent source review and any integration. Required subsequent evidence remains: actual exact engine artifact/version and candidate manifest/config/template/license/params/model bytes/custody; supported capabilities/thinking controls; fixed loopback/no-redirect/no-proxy transport and resource lifetime; CPU-only placement and bounded context/RAM/time behavior; private no-egress/config isolation; current authorized selected evidence and admitted read/citation provenance; original operation-wide usage/deadline/cancellation semantics; same prompt/evidence equivalence and useful local answer/tool/schema behavior. No binary or model was found/installed by this worker. No provider default is promoted.

E2.2 gateway/failure recovery is still required and separately gated on real profile evidence. This source offers neither a gateway nor fallback/recovery. A compatible credential-free shared application entry requires a separately reviewed contract change; this task does not weaken the shipped port. All three files freeze with exact hashes reported separately to Main.
