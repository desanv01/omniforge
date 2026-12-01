# Build context is the rebuild root. Main owns build and isolated runtime proof.
FROM python@sha256:d29f48a31a8b408ed19272ca1e7b10ebae13b240a27e862d3d4217c528e2e0c3
WORKDIR /fixture
COPY packages/contracts/capabilities/manifest.py /fixture/packages/contracts/capabilities/manifest.py
COPY services/worker/integrity_fixture.py /fixture/services/worker/integrity_fixture.py
COPY services/worker/integrity_entry.py /fixture/services/worker/integrity_entry.py
USER 65532:65532
ENTRYPOINT ["python", "-E", "-s", "-S", "-B", "-m", "services.worker.integrity_entry"]
CMD []
