# Restricted Kubernetes integrity worker

E4.2 provides one suspended Job for the fixed supplied-byte integrity evaluator. The operator submits one synthetic or otherwise non-sensitive binary frame through the Kubernetes API and collects the bounded receipt from the Job's logs. The worker reads the frame from a required read-only ConfigMap projection and calls the shipped `integrity_entry.main` with empty arguments. The data path uses no workload network connection.

## Cluster prerequisites

- Qualify a Kubernetes or K3s cluster backed by Kubernetes 1.35 or newer with Linux/amd64 CRI nodes. Enable Pod Security Admission without exemptions for this namespace or its eligible nodes, identities or runtime classes. The Namespace pins the Restricted policy to v1.35 for enforcement, auditing and warnings. The selected runtime must enforce RuntimeDefault seccomp, read-only root filesystems, the declared resource limits and local ephemeral-storage accounting. Verify Job deadline and TTL controller operation on the selected distribution. [Pod Security Standards](https://v1-35.docs.kubernetes.io/docs/concepts/security/pod-security-standards/) · [Jobs](https://kubernetes.io/docs/concepts/workloads/controllers/job/) · [TTL cleanup](https://kubernetes.io/docs/concepts/workloads/controllers/ttlafterfinished/)
- Reserve `omniforge-integrity` exclusively for this profile. Restrict writers to trusted operators and required controllers. Check effective namespace and cluster RBAC for workload creation, pod exec/attach/ephemeral-container access and writes to the namespace policy, identity and input. This profile creates no RBAC grants. Exclude the namespace from admission or external identity systems that inject sidecars, credentials, volumes, or runnable commands. Check the admitted Job before release and include the admitted Pod spec in the run evidence. [Service account token mounting](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)
- Require a CNI that enforces ingress and egress NetworkPolicy. Confirm this namespace's default deny is programmed before releasing the Job. NetworkPolicies are additive, so keep this namespace free of allow rules and verify the CNI's node-local, link-local and metadata behavior. Provide node-side controls for traffic the CNI leaves outside its policy boundary, including connections to the hosting node. [NetworkPolicy prerequisites and exceptions](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- Keep eligible nodes under Node authorization and NodeRestriction. The platform operator sets `omniforge.node-restriction.kubernetes.io/integrity-worker=true` only on qualified nodes with the exact image staged. A cluster policy that forces registry pulls is incompatible with this profile. [Node isolation](https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/) · [Pre-pulled images](https://kubernetes.io/docs/concepts/containers/images/#pre-pulled-images)

## Stage the exact image and input

The Job pins the Linux/amd64 OCI **manifest** from the retained `integrity-linux-amd64.tar` export. Stage it in the kubelet's CRI image store on each eligible node and verify that the runtime resolves the exact reference below to that manifest. Preserve the OCI manifest bytes on import. `imagePullPolicy: Never` makes a cache miss a startup failure.

| Artifact field | Exact value |
| --- | --- |
| CRI image reference | `localhost/omniforge/integrity-worker@sha256:a390b96d53c4180988aa968761499d1ac87e6f465082fe43326759a8b604293f` |
| OCI archive SHA-256 | `f884e49d4803bf5805caabcfc64dd06448a8cdddd964021570f0a8759b67c740` |
| OCI config SHA-256 | `d04db872bbb788b44663a17e9af7501d0548b9ae8b9dc3c96287308e7fc2b710` |
| Source recipe | [integrity.Dockerfile](../../executor/integrity.Dockerfile) |

Create the profile in a fresh namespace with `kubectl create -f infra/deploy/kubernetes/restricted-integrity-worker.yaml`. The file contains a Kubernetes `v1` List encoded as JSON. Confirm restricted admission, quota, CNI readiness and the suspended Job. Keep the Job suspended until its effective configuration and the input identity are verified.

Create a separate `v1` ConfigMap named `integrity-frame` in `omniforge-integrity`. The quota allows two ConfigMaps to fit the platform-provided `kube-root-ca.crt` and the immutable input. Set `immutable: true` and set `binaryData.frame` to the standard base64 encoding of the entire frame. Use a create-only request and record the input SHA-256 and ConfigMap UID with the Job UID. Prevent deletion or recreation of the input while the Job exists. The frame starts with the worker's closed UTF-8 JSON declaration and LF, followed by exactly the declared binary bytes and EOF. The entire decoded frame, including the declaration and LF, must fit within 1 MiB for this transport. ConfigMaps persist in the control plane, so use only data approved for that storage and its audit path. [Worker framing](../../../docs/phases/integrity-oci-entry-proof.md) · [ConfigMap limits and immutability](https://kubernetes.io/docs/concepts/configuration/configmap/) · [Kubernetes root CA publisher](https://kubernetes.io/docs/reference/command-line-tools-reference/feature-gates-removed/#rootcaconfigmap)

This command renders the input resource as JSON from an already framed local file. Review `integrity-frame.json` before submitting it with `kubectl create -f integrity-frame.json` through the authorized deployment channel.

```sh
python - frame.bin > integrity-frame.json <<'PY'
import base64
import json
import sys

limit = 1024 * 1024
with open(sys.argv[1], "rb") as source:
    frame = source.read(limit + 1)
if not 0 < len(frame) <= limit:
    raise SystemExit("frame must contain 1 through 1048576 bytes")
print(json.dumps({
    "apiVersion": "v1",
    "kind": "ConfigMap",
    "metadata": {"namespace": "omniforge-integrity", "name": "integrity-frame"},
    "immutable": True,
    "binaryData": {"frame": base64.b64encode(frame).decode("ascii")},
}))
PY
```

After creating the ConfigMap and confirming the prerequisites, release the reviewed Job. These commands assume a POSIX shell at the operator station. The container runs only the fixed Python command in the manifest.

```sh
kubectl -n omniforge-integrity patch job integrity-worker --type=merge -p '{"spec":{"suspend":false}}'
kubectl -n omniforge-integrity wait --for=condition=Complete job/integrity-worker --timeout=150s
kubectl -n omniforge-integrity logs job/integrity-worker -c integrity
```

Accept one complete receipt only with Job completion and a matching Job/Pod identity. Check the receipt's `integrity_verdict`; a valid mismatch receipt also exits zero. If the wait fails, inspect the Job and Pod status, including image, input, timeout and termination conditions. Discard a partial receipt or an ambiguous attempt. The Job requests one completion, zero failed-Pod retries and a 120-second active deadline. Kubernetes does not guarantee exactly-once starts, so any duplicate or stale attempt needs separate evidence. TTL permits 600 seconds to collect status and logs before the finished Job and its dependent Pod are eligible for cleanup. The ConfigMap is separately owned. Remove it after workload and evidence settlement, and create a fresh Job and input for any authorized repeat. [Job execution and cleanup](https://kubernetes.io/docs/concepts/workloads/controllers/job/)

## Verification boundary

The local contract suite parses the profile with Python's standard library and runs its fixed file adapter against the shipped worker with synthetic frames. It exercises valid, invalid and absent input. Cluster admission, CNI and CRI enforcement, remote artifact transfer, install, loss/recovery and upgrade remain open.

```sh
python -B -m unittest discover -s tests/contracts/execution -p test_kubernetes_integrity_profile.py -v
```
