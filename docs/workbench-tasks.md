# Workbench integrity exercise

Use **Case → Tasks and Lab** with a synthetic training case. The exercise compares one built-in training line with its expected SHA-256 digest. It has no input for file paths, evidence bytes, destinations, executable names or command arguments. The training line includes a trailing newline.

| Selection | What happens | Proof recorded |
| --- | --- | --- |
| Local task | The application checks the fixed bytes in process using the integrity capability. | `local_fixed` |
| Isolated lab | A fresh container reads only the training line on standard input. The host checks the exact digest and confirms removal before recording success. | `isolated_lab` |
| Simulated peer | An in-memory peer registers one lease, computes the same fixture result and returns a bounded delivery. | `simulated_peer` |

The simulated peer makes no network calls. It cannot qualify a remote worker or Kubernetes. Skills, extensions, MCP servers and live targets are outside the exercise.

## Run and stop

1. Review the case, owner, workspace, selected execution mode, fixed input, expected digest, permissions, limits and receipt retention. Only a writer can request a preview. It expires after five minutes.
2. Approve the exact preview once. A different session, workspace generation, case grant, case revision or Workbench revision requires another review. One task can hold the installation lease at a time. The lease lasts 60 seconds including setup and cleanup. Expiry withholds any late result.
3. Check the status using the task ID. A completed exercise has a matching committed receipt. If a response is lost, check the original task before starting anything else. Repeating a successful request with the same operation key cannot dispatch the exercise again.
4. Cancel a planned task to withdraw approval. Stopping a running exercise records the request first. Wait for settlement. A cancellation request alone does not prove that the process has stopped.

## Interrupted work

After a crash or lost creation response, retain the task ID. A running, cancellation-requested or cleanup-pending task blocks a second dispatch. Once the lease deadline passes, reconcile the original task from its case under current write authority. The lab checks the exact generated name, lease label, full container ID, image ID and absence of mounts before removing an owned container. A final empty query must confirm removal. Uncertain cleanup stays blocked. Never remove containers by a shared label alone.

Reconciliation closes the task as interrupted or canceled. It never turns a late reply into a saved result. If the isolated runtime is missing or unavailable, preserve the original receipt, check the approved local engine and retry reconciliation after it becomes available. Do not switch engines or pull an image automatically.

## Runtime and retention

The lab requires the same preinstalled Linux amd64 image as the offline Review example, pinned by image ID `sha256:e7842d0531b98c203d9a77a30a5e95584b6b36f3ec6b5a2a649f9b9b31bbc044`. The only entry point is the image's SHA-256 utility. The launcher uses the fixed local engine, empty CLI configuration, no pull, disabled networking, no host mounts, a read-only root, an unprivileged user, no added privileges, all capabilities dropped, and the pinned Review syscall filter. There is no shell or container-engine socket in the task. The lab requests one CPU, one CPU-second, eight processes, 16 MiB of memory and no additional swap allowance. Host verification accepts only the expected short digest line.

The task journal admits at most 4,096 previews per case. Successful results append one `task_receipt` to the portable v5 case history. The receipt identifies the fixed capability, version, execution mode, manifest, byte count and digest. It carries no session binding, permission, lease or executable instruction. Restoring a receipt cannot restart a task. Keep local authority records separate from the portable case.

The offline contract tests use a fake database adapter, scripted delivery and a simulated process. Actual isolation and cleanup on a particular Windows installation require an independent run with the pinned local image. The in-process and simulated modes make no separate operating-system resource isolation claim.
