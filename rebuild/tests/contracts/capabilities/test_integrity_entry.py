"""Synthetic pipes and installed-Python CLI only; no container operations."""
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from packages.contracts.capabilities.manifest import (
    CapabilityManifest, FixtureLimits, IntegrityParameters, MAX_INPUT_BYTES,
)
from services.worker.integrity_entry import (
    INVALID, IO_FAILURE, MAX_DECLARATION_BYTES, admit_declaration, evaluate_stream, main,
)
from services.worker.integrity_fixture import evaluate_integrity


class ShortReader(io.BytesIO):
    def read(self, size=-1):
        return super().read(min(size, 3))


class ShortWriter(io.BytesIO):
    def write(self, data):
        return super().write(data[:3])


class EntryProof(unittest.TestCase):
    def manifest(self, content=b"\x00\xffsynthetic\r\n"):
        return CapabilityManifest(IntegrityParameters(hashlib.sha256(content).hexdigest(), len(content)),
                                  FixtureLimits(MAX_INPUT_BYTES, 4096, 100, 50, 1048576))

    def declaration(self, manifest, size):
        return {"schema_version": 1, "manifest": manifest.metadata(), "supplied_bytes": size}

    def wire(self, content, manifest=None):
        manifest = manifest or self.manifest(content)
        return json.dumps(self.declaration(manifest, len(content))).encode() + b"\n" + content

    def invoke(self, wire, args=()):
        out, err = ShortWriter(), ShortWriter()
        code = main(args, ShortReader(wire), out, err)
        return code, out.getvalue(), err.getvalue()

    def refuse(self, wire):
        self.assertEqual(self.invoke(wire), (2, b"", INVALID))

    def test_exact_binary_empty_and_boundary_receipts(self):
        for content in (b"", b"\x00\xffsynthetic\r\n", b"a" * MAX_INPUT_BYTES):
            manifest = self.manifest(content)
            code, out, err = self.invoke(self.wire(content, manifest))
            self.assertEqual((code, err), (0, b""))
            self.assertEqual(out, evaluate_integrity(manifest, content))
            self.assertLessEqual(len(out), manifest.limits.output_bytes)
            self.assertEqual(json.loads(out)["resource_limits"], "not_evaluated")

    def test_mismatches_are_receipts_and_output_cap_refuses(self):
        manifest = self.manifest(b"abc")
        for params in (IntegrityParameters("0" * 64, 3),
                       IntegrityParameters(manifest.parameters.expected_sha256, 2)):
            code, out, err = self.invoke(self.wire(b"abc", replace(manifest, parameters=params)))
            self.assertEqual((code, err), (0, b""))
            self.assertEqual(json.loads(out)["integrity_verdict"], "mismatch")
        self.refuse(self.wire(b"abc", replace(manifest, limits=replace(manifest.limits, output_bytes=256))))

    def test_truncation_trailing_and_bounded_header(self):
        wire = self.wire(b"abc")
        for invalid in (b"", b"{}", wire[:-1], wire + b"x", wire + b"\n",
                        b" " * (MAX_DECLARATION_BYTES + 1) + b"\n", b"\xff\n"):
            self.refuse(invalid)

    def test_closed_duplicate_and_forged_declarations(self):
        for mutate in (
                lambda d: d.update(extra="PRIVATE_SENTINEL"),
                lambda d: d.update(schema_version=True),
                lambda d: d.update(supplied_bytes=True),
                lambda d: d.update(supplied_bytes=MAX_INPUT_BYTES + 1),
                lambda d: d["manifest"].update(id="PRIVATE_SENTINEL"),
                lambda d: d["manifest"].update(manifest_sha256="0" * 64),
                lambda d: d["manifest"].update(status="executed"),
                lambda d: d["manifest"].update(integrity_verdict="match"),
                lambda d: d["manifest"]["privileges"].update(shell=True),
                lambda d: d["manifest"]["resources"].update(cpu_time_ms=101),
                lambda d: d["manifest"]["input"].update(max_bytes=0),
                lambda d: d["manifest"]["parameters"].update(expected_bytes=3.0)):
            value = self.declaration(self.manifest(b"abc"), 3)
            mutate(value)
            self.refuse(json.dumps(value).encode() + b"\nabc")
        raw = self.wire(b"abc")
        self.refuse(raw.replace(b'"supplied_bytes": 3', b'"supplied_bytes": 3, "supplied_bytes": 3'))
        self.refuse(raw.replace(b'"expected_bytes": 3', b'"expected_bytes": 3, "expected_bytes": 3'))
        for value in (b'{"schema_version":NaN}\n', b"[" * 1100 + b"\n"):
            self.refuse(value)

    def test_exact_header_admission_and_fixed_argv(self):
        manifest = self.manifest(b"abc")
        raw = json.dumps(self.declaration(manifest, 3)).encode()
        admitted, size = admit_declaration(raw)
        self.assertEqual((admitted.id, size), (manifest.id, 3))
        self.assertEqual(self.invoke(self.wire(b"abc"), ["PRIVATE_SENTINEL"]), (2, b"", INVALID))

    def test_read_write_and_flush_failures_are_fixed(self):
        class BrokenRead:
            def read(self, size): raise OSError("PRIVATE_SENTINEL")
        class InvalidRead:
            def read(self, size): return None
        class BrokenWrite:
            def write(self, data): raise OSError("PRIVATE_SENTINEL")
        class StalledWrite:
            def write(self, data): return 0
        class BrokenFlush(io.BytesIO):
            def flush(self): raise OSError("PRIVATE_SENTINEL")
        for reader in (BrokenRead(), InvalidRead()):
            out, err = io.BytesIO(), ShortWriter()
            self.assertEqual(main([], reader, out, err), 3)
            self.assertEqual((out.getvalue(), err.getvalue()), (b"", IO_FAILURE))
        for writer in (BrokenWrite(), StalledWrite(), BrokenFlush()):
            err = ShortWriter()
            self.assertEqual(main([], io.BytesIO(self.wire(b"abc")), writer, err), 3)
            self.assertEqual(err.getvalue(), IO_FAILURE)
        self.assertEqual(main([], io.BytesIO(b""), io.BytesIO(), BrokenWrite()), 3)

    def test_actual_fixed_python_cli_binary_pipes(self):
        root = Path(__file__).resolve().parents[3]
        command = [sys.executable, "-E", "-s", "-S", "-B", "-m", "services.worker.integrity_entry"]
        content = b"\x00\xff\x80\r\nsynthetic"
        for wire, expected_code in ((self.wire(content), 0), (self.wire(content) + b"x", 2)):
            result = subprocess.run(command, input=wire, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    cwd=root, timeout=10, check=False)
            self.assertEqual(result.returncode, expected_code)
            if expected_code == 0:
                self.assertEqual(result.stdout, evaluate_integrity(self.manifest(content), content))
                self.assertEqual(result.stderr, b"")
            else:
                self.assertEqual((result.stdout, result.stderr), (b"", INVALID))

    def test_actual_closed_stdout_and_stderr_peers(self):
        root = Path(__file__).resolve().parents[3]
        command = [sys.executable, "-E", "-s", "-S", "-B", "-m", "services.worker.integrity_entry"]
        for closed_stream in ("stdout", "stderr"):
            read_fd, write_fd = os.pipe()
            os.close(read_fd)  # No reader exists before the child can write.
            try:
                process = subprocess.Popen(
                    command, stdin=subprocess.PIPE, cwd=root,
                    stdout=write_fd if closed_stream == "stdout" else subprocess.PIPE,
                    stderr=write_fd if closed_stream == "stderr" else subprocess.PIPE,
                )
            finally:
                os.close(write_fd)
            try:
                out, err = process.communicate(self.wire(b"abc") if closed_stream == "stdout"
                                               else b"", timeout=10)
            except BaseException:
                process.kill()
                process.communicate()
                raise
            self.assertEqual(process.returncode, 3)
            if closed_stream == "stdout":
                self.assertIsNone(out)
                self.assertEqual(err, IO_FAILURE)
            else:
                self.assertEqual(out, b"")
                self.assertIsNone(err)

    def test_image_definition_has_only_fixed_sources_and_argv(self):
        root = Path(__file__).resolve().parents[3]
        dockerfile = (root / "infra/executor/integrity.Dockerfile").read_text()
        instructions = [line for line in dockerfile.splitlines() if line and not line.startswith("#")]
        self.assertEqual([line.split()[0] for line in instructions],
                         ["FROM", "WORKDIR", "COPY", "COPY", "COPY", "USER", "ENTRYPOINT", "CMD"])
        self.assertEqual(instructions[0], "FROM python@sha256:d29f48a31a8b408ed19272ca1e7b10ebae13b240a27e862d3d4217c528e2e0c3")
        self.assertEqual(json.loads(instructions[-2].split(" ", 1)[1]),
                         ["python", "-E", "-s", "-S", "-B", "-m", "services.worker.integrity_entry"])
        self.assertEqual(instructions[-1], "CMD []")


if __name__ == "__main__":
    unittest.main()
