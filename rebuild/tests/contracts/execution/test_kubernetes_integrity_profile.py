"""Offline profile checks and synthetic runs of the fixed file adapter."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from packages.contracts.capabilities.manifest import (
    CapabilityManifest, FixtureLimits, IntegrityParameters,
)
from services.worker.integrity_entry import INVALID
from services.worker.integrity_fixture import evaluate_integrity


ROOT = Path(__file__).resolve().parents[3]
PROFILE = ROOT / "infra/deploy/kubernetes/restricted-integrity-worker.yaml"
NAMESPACE = "omniforge-integrity"
IMAGE = (
    "localhost/omniforge/integrity-worker@sha256:"
    "a390b96d53c4180988aa968761499d1ac87e6f465082fe43326759a8b604293f"
)


class KubernetesIntegrityProfile(unittest.TestCase):
    def setUp(self):
        profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        self.assertEqual((profile["apiVersion"], profile["kind"]), ("v1", "List"))
        objects = profile["items"]
        self.assertEqual(
            [(obj["apiVersion"], obj["kind"]) for obj in objects],
            [
                ("v1", "Namespace"),
                ("networking.k8s.io/v1", "NetworkPolicy"),
                ("v1", "ServiceAccount"),
                ("v1", "ResourceQuota"),
                ("batch/v1", "Job"),
            ],
        )
        self.namespace, self.network, self.identity, self.quota, job = objects
        for obj in objects[1:]:
            self.assertEqual(obj["metadata"]["namespace"], NAMESPACE)
        self.job = job["spec"]
        self.pod = self.job["template"]["spec"]
        self.container, = self.pod["containers"]

    def test_dedicated_namespace_and_denied_ambient_access(self):
        metadata = self.namespace["metadata"]
        self.assertEqual(metadata["name"], NAMESPACE)
        for mode in ("enforce", "audit", "warn"):
            self.assertEqual(metadata["labels"][f"pod-security.kubernetes.io/{mode}"], "restricted")
            self.assertEqual(metadata["labels"][f"pod-security.kubernetes.io/{mode}-version"], "v1.35")
        self.assertEqual(self.network["spec"], {
            "podSelector": {}, "policyTypes": ["Ingress", "Egress"],
            "ingress": [], "egress": [],
        })
        self.assertEqual(self.identity["metadata"]["name"], self.pod["serviceAccountName"])
        self.assertIs(self.identity["automountServiceAccountToken"], False)
        for field in ("automountServiceAccountToken", "enableServiceLinks",
                      "hostNetwork", "hostPID", "hostIPC"):
            self.assertIs(self.pod[field], False)
        self.assertEqual(self.pod["os"], {"name": "linux"})
        self.assertEqual(self.pod["nodeSelector"], {
            "kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64",
            "omniforge.node-restriction.kubernetes.io/integrity-worker": "true",
        })
        self.assertEqual(self.pod["securityContext"], {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        })
        self.assertEqual(self.container["securityContext"], {
            "privileged": False, "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        for field in ("initContainers", "ephemeralContainers", "imagePullSecrets", "nodeName"):
            self.assertNotIn(field, self.pod)
        for field in ("env", "envFrom", "lifecycle", "ports", "livenessProbe",
                      "startupProbe", "readinessProbe", "volumeDevices"):
            self.assertNotIn(field, self.container)

    def test_pinned_image_and_bounded_job(self):
        self.assertEqual(self.container["image"], IMAGE)
        self.assertEqual(self.container["imagePullPolicy"], "Never")
        self.assertEqual(self.container["workingDir"], "/fixture")
        self.assertIs(self.container["stdin"], False)
        self.assertIs(self.container["tty"], False)
        self.assertEqual(self.pod["restartPolicy"], "Never")
        self.assertEqual(self.pod["terminationGracePeriodSeconds"], 1)
        self.assertIs(self.job["suspend"], True)
        for field, value in {
            "completions": 1, "parallelism": 1, "backoffLimit": 0,
            "activeDeadlineSeconds": 120, "ttlSecondsAfterFinished": 600,
        }.items():
            self.assertEqual(self.job[field], value)
        limits = {"cpu": "250m", "memory": "64Mi", "ephemeral-storage": "16Mi"}
        self.assertEqual(self.container["resources"], {"requests": limits, "limits": limits})
        self.assertEqual(self.quota["spec"]["hard"], {
            "count/jobs.batch": "1", "count/configmaps": "2", "pods": "1",
            **{f"{scope}.{resource}": value
               for scope in ("requests", "limits") for resource, value in limits.items()},
        })
        self.assertEqual(self.container["volumeMounts"], [
            {"name": "input", "mountPath": "/input", "readOnly": True},
        ])
        self.assertEqual(self.pod["volumes"], [{
            "name": "input", "configMap": {
                "name": "integrity-frame", "optional": False, "defaultMode": 0o444,
                "items": [{"key": "frame", "path": "frame"}],
            },
        }])

    def test_fixed_command_consumes_only_the_supplied_frame(self):
        command = self.container["command"]
        self.assertEqual(command, ["/usr/local/bin/python", "-E", "-s", "-S", "-B", "-c"])
        adapter, = self.container["args"]
        self.assertEqual(adapter, (
            "from services.worker.integrity_entry import main\n\n"
            'with open("/input/frame", "rb") as frame:\n'
            "    raise SystemExit(main(argv=[], stdin=frame))"
        ))
        content = b"\x00\xffsynthetic\r\n"
        manifest = CapabilityManifest(
            IntegrityParameters(hashlib.sha256(content).hexdigest(), len(content)),
            FixtureLimits(1024, 4096, 100, 50, 1048576),
        )
        declaration = {"schema_version": 1, "manifest": manifest.metadata(),
                       "supplied_bytes": len(content)}
        wire = json.dumps(declaration).encode("utf-8") + b"\n" + content
        with TemporaryDirectory() as directory:
            frame = Path(directory) / "frame"
            local_adapter = adapter.replace('"/input/frame"', repr(str(frame)), 1)
            argv = [sys.executable, *command[1:], local_adapter]

            frame.write_bytes(wire)
            ok = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=10)
            self.assertEqual((ok.returncode, ok.stdout, ok.stderr),
                             (0, evaluate_integrity(manifest, content), b""))

            frame.write_bytes(wire + b"x")
            invalid = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=10)
            self.assertEqual((invalid.returncode, invalid.stdout, invalid.stderr),
                             (2, b"", INVALID))

            frame.unlink()
            missing = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=10)
            self.assertNotEqual(missing.returncode, 0)
            self.assertEqual(missing.stdout, b"")


if __name__ == "__main__":
    unittest.main()
