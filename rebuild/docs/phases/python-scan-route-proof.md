# P07 authenticated passive Python scan route

`build_python_scan_router` returns an empty router by default. With explicit
opt-in, the factory takes the application's authenticated principal dependency,
engine, evidence root and catalog root. It registers a POST at
`/api/v1/cases/{case_id}/artifacts/{association_id}/source/python-scan`.
Authentication precedes request stream consumption. The route accepts only the
two path selectors and an empty body. It delegates grant checks, committed
evidence selection and fixed-rule scanning to `compose_python_observer`.

The response uses `PythonScanReceipt`, which exposes metadata, finding identities
and byte spans. The route applies `Cache-Control: private, no-store` to successful
responses and handled refusals. Authentication failures carry a Bearer challenge.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_python_scan_route.py -v
```

Two focused tests passed. The fixture mounts the actual router in an isolated
FastAPI app and dispatches ASGI requests through authentication, routing and
serialization. It uses real temporary catalog and evidence files, synthetic
grant rows, and inline threadpool dispatch. It checks the exact finding span,
response privacy, missing authentication, invalid input and revoked access.

The product app can include the router only when explicitly configured, passing
its existing `event_principal` dependency and application-owned storage and
engine settings. Product mounting and PostgreSQL verification remain pending.
