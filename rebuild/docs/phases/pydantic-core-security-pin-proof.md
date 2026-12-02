# Pydantic/core security pin correction

3 December 2026. Dependency source/lock proof only; no runtime or vulnerability
reproduction was performed.

The API direct pin changes from `pydantic==2.14.1` to exactly
`pydantic==2.14.2`. Official upstream advisories include2.14.1 in the affected
ranges for extra-key JSON validation and aliased TypedDict/dataclass extra-data
validation; both identify2.14.2 as fixed. Exact2.14.2 release metadata requires
`pydantic-core==2.50.2`. The solver selected that matching version, replacing
2.50.1. This addresses the declared patch thresholds without claiming absence
of other vulnerabilities or actual application execution compatibility.
[JSON validation advisory](https://github.com/pydantic/pydantic/security/advisories/GHSA-qpmf-fgh3-ff25),
[alias validation advisory](https://github.com/pydantic/pydantic/security/advisories/GHSA-3r8g-cqwr-jr29),
[exact Pydantic metadata](https://pypi.org/pypi/pydantic/2.14.2/json),
[exact core metadata](https://pypi.org/pypi/pydantic-core/2.50.2/json).

## Baseline and exact delta

Before editing, sibling and delivered pyproject both matched SHA256
`ffef2b5a047bf9b5bbab296d3986573678933afed2e94da736457f135b986283`;
both lockfiles matched
`85f6775078a93ea399b6be891295bca44e79c5f1c4b1fee1ce1fad1ee9277afa`.
The delivery remains untouched.

Only the direct Pydantic manifest pin, the two registry lock records and the
virtual project's corresponding requirement changed. An inert standard-library
TOML/serialized-block comparison passed:30 package names before and after, no
added/removed nodes,27 unrelated package records unchanged including artifact
URLs/hashes/dependencies. Lock header/version/Python/constraint metadata is
unchanged. The manifest is exactly the previous text with that single version
replacement. Default unrelated pins, dev group, opt-in `e5-oidc` and CFFI/
pycparser constraints are unchanged. No scheduler, workflow or generated file
is edited here.

## Executed bounded resolution

Existing uv0.11.25 and CPython3.11.15 were used. The one exact public-PyPI
network approval was accepted. No automatic denial or unchanged retry occurred.
Inherited environment values were limited to Windows system-root/temp variables,
then explicit uv limits; no index/proxy/provider/trace variables were inherited.
HTTP retries0, timeout15 seconds, concurrency1; outer subprocess bound60 seconds.

```text
uv lock --project <owned API project> --python <existing CPython3.11.15> --default-index https://pypi.org/simple --no-cache --no-config --no-sources --no-build --no-python-downloads --keyring-provider disabled --color never --no-progress
```

Actual child exit0, settled and awaited in2.703 seconds; uv reported30 packages
in2.06 seconds and only:

```text
Updated pydantic v2.14.1 -> v2.14.2
Updated pydantic-core v2.50.1 -> v2.50.2
```

No source build, install, import, vulnerability reproduction, database, HTTP
service, WSL, credential, provider, shared venv or Git operation occurred.
`--no-cache` uses ephemeral resolver storage. No wheel-payload integrity or
runtime test result is inferred from metadata resolution.

## Published target artifact entries

All replacement registry sources remain official PyPI. The lock records these
exact published wheel hashes, including CPython3.11 Windowsx64 and glibc Linuxx64
core candidates. The Linux entry has a glibc2.17 floor. This is artifact ledger
evidence, not downloaded-byte verification, native ABI qualification or actual
wheel use. Other universal-lock artifacts do not expand the supported target
policy; no source fallback is authorized.

| Filename | Locked published SHA256 |
| --- | --- |
| pydantic-2.14.2-py3-none-any.whl | `7efbf7507b937931cd32a5755acb00ea1cf5ccb1d4e8067a5850d5069e382118` |
| pydantic_core-2.50.2-cp311-cp311-win_amd64.whl | `b958c217c6e56bef261f516e4caf5d490b079ad6a428752afada5a764cca6c71` |
| pydantic_core-2.50.2-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.whl | `86e7abd24a67f61a4bfe8df059b67a2bdd8bf33705178e98463195d140bd3780` |

Main owns independent review, intended-head installed CI/application validation,
actual byte/provenance/native-notice checks and Git integration. This correction
does not retrospectively alter or release the held private LangGraph lock;
that experiment requires its separately reviewed exact corrected list and proof.
