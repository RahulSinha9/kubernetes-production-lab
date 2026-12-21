"""Validate baseline production-safety controls in Kubernetes YAML manifests."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml


def load_documents(path: Path) -> list[dict[str, Any]]:
    """Load Kubernetes YAML documents, ignoring empty documents."""
    with path.open(encoding="utf-8") as stream:
        documents = [item for item in yaml.safe_load_all(stream) if item is not None]
    if not all(isinstance(item, dict) for item in documents):
        raise ValueError(f"{path}: every YAML document must be a Kubernetes object")
    return documents


def validate_deployment(document: dict[str, Any]) -> list[str]:
    """Return policy violations for a Deployment manifest."""
    errors: list[str] = []
    metadata = document.get("metadata") or {}
    name = metadata.get("name", "<unnamed>")
    spec = document.get("spec") or {}
    replicas = spec.get("replicas", 1)
    if not isinstance(replicas, int) or replicas < 2:
        errors.append(f"{name}: production Deployment must request at least 2 replicas")

    pod_spec = ((spec.get("template") or {}).get("spec") or {})
    if pod_spec.get("automountServiceAccountToken") is not False:
        errors.append(f"{name}: disable automatic service-account token mounting")

    pod_security = pod_spec.get("securityContext") or {}
    if pod_security.get("runAsNonRoot") is not True:
        errors.append(f"{name}: pod must set runAsNonRoot: true")
    if (pod_security.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        errors.append(f"{name}: pod must use the RuntimeDefault seccomp profile")

    containers = pod_spec.get("containers") or []
    if not containers:
        errors.append(f"{name}: at least one container is required")
    for container in containers:
        container_name = container.get("name", "<unnamed>")
        image = container.get("image", "")
        if not image or image.endswith(":latest") or "@sha256:" not in image:
            errors.append(f"{name}/{container_name}: use an image pinned by digest")
        security = container.get("securityContext") or {}
        if security.get("allowPrivilegeEscalation") is not False:
            errors.append(f"{name}/{container_name}: disable privilege escalation")
        if security.get("readOnlyRootFilesystem") is not True:
            errors.append(f"{name}/{container_name}: root filesystem must be read-only")
        if security.get("runAsNonRoot") is not True:
            errors.append(f"{name}/{container_name}: container must run as non-root")
        capabilities = security.get("capabilities") or {}
        if "ALL" not in capabilities.get("drop", []):
            errors.append(f"{name}/{container_name}: drop all Linux capabilities")
        resources = container.get("resources") or {}
        for section in ("requests", "limits"):
            if not resources.get(section):
                errors.append(f"{name}/{container_name}: resources.{section} is required")
        for probe in ("readinessProbe", "livenessProbe"):
            if not container.get(probe):
                errors.append(f"{name}/{container_name}: {probe} is required")
    return errors


def validate_documents(documents: list[dict[str, Any]]) -> list[str]:
    """Validate supported Kubernetes resources in a manifest collection."""
    errors: list[str] = []
    for document in documents:
        if document.get("kind") == "Deployment":
            errors.extend(validate_deployment(document))
    if not any(document.get("kind") == "Deployment" for document in documents):
        errors.append("manifest collection must contain at least one Deployment")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="Kubernetes YAML manifest to validate")
    args = parser.parse_args()
    try:
        errors = validate_documents(load_documents(args.manifest))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"OK: {args.manifest} passed Kubernetes workload policy checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
