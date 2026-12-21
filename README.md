# Kubernetes Production Lab

A hands-on Kubernetes example with a small HTTP API, hardened workload manifests, and a Python policy validator. It demonstrates production-oriented defaults without requiring a live cluster for unit tests.

## Included

- Two-replica Deployment with rolling updates, startup/readiness/liveness probes, and CPU/memory requests and limits.
- Non-root container, read-only root filesystem, dropped Linux capabilities, and RuntimeDefault seccomp.
- ServiceAccount token automount disabled.
- ClusterIP Service, CPU-based HPA, PodDisruptionBudget, and namespace-scoped ingress NetworkPolicy.
- Python validator and tests for workload hardening controls.
- CI that runs tests, lint, manifest validation, and a Docker build.

## Requirements

- Python 3.10+
- Docker for building the sample image
- Kubernetes 1.25+ for the manifests (HPA v2 and PodDisruptionBudget v1)

## Local validation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
pytest -q
ruff check .
k8s-lab-validate k8s/production.yaml
docker build -t production-lab-api:0.1.0 .
```

The validator is a policy guardrail for this repository's Deployment examples, not a complete Kubernetes schema validator. Use `kubectl apply --dry-run=server` against a suitable cluster to validate API compatibility.

## Build and deploy

The manifest expects an image at `ghcr.io/rahulsinha9/kubernetes-production-lab/sample-api:0.1.0`. Build and publish the image to a registry accessible by your cluster, then update the manifest to the resulting immutable image digest:

```bash
docker build -t ghcr.io/rahulsinha9/kubernetes-production-lab/sample-api:0.1.0 .
docker push ghcr.io/rahulsinha9/kubernetes-production-lab/sample-api:0.1.0
```

For production, replace the version tag in `k8s/production.yaml` with `image@sha256:<verified-digest>` after verifying the published digest. The policy validator rejects the floating `latest` tag, but a version tag can still be moved by a registry publisher; a digest is the stronger deployment pin.

```bash
kubectl apply -f k8s/production.yaml
kubectl -n production-lab rollout status deployment/sample-api
kubectl -n production-lab get deploy,svc,hpa,pdb,networkpolicy
```

The NetworkPolicy permits ingress from pods in the same namespace only. Adapt it to your ingress controller or gateway design before exposing the service. The HPA requires Metrics Server. The PDB protects voluntary disruptions; it does not guarantee availability during node or zone failures.

## Security and operations

- Do not add credentials to manifests or commit registry secrets.
- Review image provenance and scan the image before publishing.
- Set an image digest and verify it belongs to the intended build.
- The sample API is intentionally stateless and does not need Kubernetes API access.
- These manifests are a learning baseline, not a drop-in production platform. Review network, storage, observability, backup, admission, and cluster-specific policies before use.
