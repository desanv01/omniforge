# Scheduler Pydantic security pin proof

Assignment: OF-DEPENDENCIES-PYDANTIC-SCHEDULER-PATCH-A. Date: 3 December 2026.

Both scheduler dependency roots now pin Pydantic 2.14.2 and resolve its required pydantic-core 2.50.2. The official [GHSA-qpmf-fgh3-ff25 advisory](https://github.com/pydantic/pydantic/security/advisories/GHSA-qpmf-fgh3-ff25) identifies Pydantic versions from 2.13.0 through versions below 2.14.2 as affected and 2.14.2 as patched. The maintainer's [2.14.2 dependency declaration](https://raw.githubusercontent.com/pydantic/pydantic/v2.14.2/pyproject.toml) requires pydantic-core exactly 2.50.2. No vulnerability reproduction was performed.

## Exact narrow changes

- infra/scheduler/pyproject.toml adds the exact pydantic==2.14.2 constraint beside the unchanged hatchet-sdk==1.41.1 dependency. The old scheduler proof lock obtained Pydantic 2.14.1 transitively.
- infra/scheduler/worker-runtime/pyproject.toml changes its existing exact Pydantic constraint from 2.14.1 to 2.14.2. All other direct dependency and Python constraints remain unchanged.
- Each uv.lock changes only its own root dependency declaration, Pydantic 2.14.1 to 2.14.2, and pydantic-core 2.50.1 to 2.50.2. Every unrelated package block, version, dependency graph, source and artifact entry remains unchanged. Lock headers and Python/marker semantics are preserved.
- Both requirements exports retain exact versions and all locked artifact hashes. Only Pydantic/core package blocks change, including the scheduler proof's new direct-dependency annotation. Original portable header conventions are preserved in each export; private interpreter/cache paths do not enter either file.

No additional compatibility pin was required. The scheduler proof resolves 29 packages including its virtual root, and the worker-runtime root resolves 38 including its virtual root. No root/core-app dependency file, runtime source, Dockerfile, image definition or historical artifact/proof was changed. The previous dependency images and installed environments were not rebuilt or upgraded by this source/lock operation.

## Executed metadata resolution and export

The existing uv 0.11.25 binary and existing CPython 3.11.15 interpreter were positively identified. No tool/interpreter installation or download occurred. Each root was resolved once against the explicit official https://pypi.org/simple index, allowing only the targeted Pydantic update and its required dependency. Builds, tool.uv source overrides, configuration discovery, Python downloads and keyring access were disabled. HTTP timeout was bounded to 30 seconds with zero retries.

Portable resolution template (ROOT is one of the two owned roots; interpreter/cache placeholders are intentionally private):

```text
uv lock --project ROOT --python EXISTING_CPYTHON_3_11_15 --no-python-downloads --no-build --no-sources --no-config --default-index https://pypi.org/simple --keyring-provider disabled --cache-dir PRIVATE_CACHE --upgrade-package pydantic==2.14.2
```

Scheduler proof: exit 0, 29 packages resolved in 1.36 seconds, exactly Pydantic/core updated. Worker runtime: exit 0, 38 packages resolved in 460 ms, exactly Pydantic/core updated. No resolution failure or retry occurred.

Both requirements files were then generated with uv export --locked --offline --format requirements-txt --no-dev --no-emit-project --no-header, the same no-build/no-config/no-sources/no-Python-download flags, explicit existing interpreter and private cache. Both exports exited 0. The existing scheduler proof's portable two-line command header was restored exactly; the worker-runtime export retains its original header-free convention. Export bodies are generated rather than hand-edited hash lists. The locked assertion and offline mode prevent export-time graph/network drift.

The bounded private cache contains 156 files totaling 48,450,410 bytes, consisting of uv metadata/interpreter/index/lock cache records. Inspection found no .py/.pyc/.pyd/.dll package code or .whl/.gz/.zip package archives there. It is retained privately for review, outside public source delivery. No cached package was installed, built, imported or executed.

## Focused verification

Read-only standard-library TOML/text/hash audits compared the captured original six files with the final files. They established that only each root block plus Pydantic/core blocks changed in either lock, only Pydantic/core blocks changed in exports, and both original export headers are preserved. Every other locked package and export block remains unchanged.

For all 28 scheduler proof registry packages and all 37 worker-runtime registry packages, the audit independently parsed exported exact versions and complete SHA-256 sets and required equality with every corresponding locked sdist/wheel hash set. All assertions passed. Both roots contain Pydantic 2.14.2 and core 2.50.2; no additional graph delta was found. There was no application/library test run, exploit test, installed package import, build or dependency-image execution.

Pydantic 2.14.2 has two locked artifacts: sdist SHA-256 fb7b2db6cefe8414dd612edeede49c4c433acb0432b0f92b95024e45f66c505d and wheel SHA-256 7efbf7507b937931cd32a5755acb00ea1cf5ccb1d4e8067a5850d5069e382118. pydantic-core 2.50.2 has 32 locked artifacts including sdist SHA-256 1b0e8dc3932cf4e9ed5727570325cacc716b9409ffc794a221c0ccc72e8eb775. All are retained in the hashed exports; actual distributions were not installed or executed here.

## Frozen source hashes and limits

- infra/scheduler/pyproject.toml: 91a6fe384b4173e5fc2dc0ca0ff8feea412965c1d1f6043f79232afed3deabd1
- infra/scheduler/uv.lock: 9bae1cc6aaa168fad30c02298e1d23287b6ecfb2b83f128ae7fdeb2bb816f5da
- infra/scheduler/requirements.txt: 76bb5e0101b84ad83acc589b8822b760f285846a082dd5074b557e536c692fe9
- infra/scheduler/worker-runtime/pyproject.toml: 4194adf26dc4e25e1b5c616c66b0162554b667e974009b559711afa606911589
- infra/scheduler/worker-runtime/uv.lock: 6a59eb371cb145a4e2024034bafa0d7b29fc2a677a1c6fc3ecaad583f4fe7d78
- infra/scheduler/worker-runtime/requirements.txt: 614c28a7b44524ed75539f4d1a5dd4f8cc1edcd7852cad7c1ab48858dd4dc86b

Only these six assigned existing files and this new proof belong to the public change. Proof hash is reported separately to avoid self-reference. Resolution establishes dependency compatibility at the metadata level only. Runtime compatibility, installed-environment remediation, image rebuilds, CI and integration are not claimed. Core app locks belong to a separate owner. No service/configuration/credential/DB/WSL/Git operation or exploit reproduction occurred. Main owns independent review and delivery; no operation remains active.
