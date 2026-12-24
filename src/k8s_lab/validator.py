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
    if not isinstance(replicas, int) or isinstance(replicas, bool) or replicas < 2:
        errors.append(f"{name}: production Deployment must request at least 2 replicas")

    selector = ((spec.get("selector") or {}).get("matchLabels") or {})
    pod_template = spec.get("template") or {}
    template_labels = ((pod_template.get("metadata") or {}).get("labels") or {})
    if not selector:
        errors.append(f"{name}: Deployment selector.matchLabels must not be empty")
    elif any(template_labels.get(key) != value for key, value in selector.items()):
        errors.append(f"{name}: pod-template labels must satisfy the Deployment selector")

    pod_spec = (pod_template.get("spec") or {})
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
        if not image or image.endswith(":latest"):
            errors.append(f"{name}/{container_name}: use an explicit version tag or image digest")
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


def selector_matches(labels: dict[str, Any], selector: dict[str, Any]) -> bool:
    """Return whether pod labels satisfy a Kubernetes LabelSelector subset."""
    match_labels = selector.get("matchLabels") or {}
    if not isinstance(match_labels, dict):
        return False
    if any(labels.get(key) != value for key, value in match_labels.items()):
        return False

    expressions = selector.get("matchExpressions") or []
    if not isinstance(expressions, list):
        return False
    for expression in expressions:
        if not isinstance(expression, dict):
            return False
        key = expression.get("key")
        operator = expression.get("operator")
        values = expression.get("values") or []
        if not isinstance(key, str) or not key or not isinstance(values, list):
            return False
        present = key in labels
        value = labels.get(key)
        if operator == "In":
            if not values or not present or value not in values:
                return False
        elif operator == "NotIn":
            if not values or (present and value in values):
                return False
        elif operator == "Exists":
            if values or not present:
                return False
        elif operator == "DoesNotExist":
            if values or present:
                return False
        else:
            return False
    return True


def validate_documents(documents: list[dict[str, Any]]) -> list[str]:
    """Validate workload policies and references across a manifest collection."""
    errors: list[str] = []
    deployments: dict[tuple[str, str], dict[str, Any]] = {}
    service_accounts: set[tuple[str, str]] = set()

    for document in documents:
        kind = document.get("kind")
        metadata = document.get("metadata") or {}
        namespace = metadata.get("namespace", "default")
        name = metadata.get("name", "<unnamed>")
        if kind == "Deployment":
            errors.extend(validate_deployment(document))
            deployments[(namespace, name)] = document
        elif kind == "ServiceAccount":
            service_accounts.add((namespace, name))
            if document.get("automountServiceAccountToken") is not False:
                errors.append(
                    f"{namespace}/{name}: ServiceAccount must disable automatic token mounting"
                )

    if not deployments:
        errors.append("manifest collection must contain at least one Deployment")
        return errors

    for (namespace, name), deployment in deployments.items():
        pod_spec = (((deployment.get("spec") or {}).get("template") or {}).get("spec") or {})
        account = pod_spec.get("serviceAccountName", "default")
        if account != "default" and (namespace, account) not in service_accounts:
            errors.append(
                f"{namespace}/{name}: referenced ServiceAccount {account!r} is missing "
                "from the manifest collection"
            )

    for document in documents:
        kind = document.get("kind")
        metadata = document.get("metadata") or {}
        namespace = metadata.get("namespace", "default")
        name = metadata.get("name", "<unnamed>")
        spec = document.get("spec") or {}

        if kind == "HorizontalPodAutoscaler":
            target = spec.get("scaleTargetRef") or {}
            if target.get("kind") == "Deployment":
                key = (namespace, target.get("name", ""))
                if key not in deployments:
                    errors.append(
                        f"{namespace}/{name}: HPA target Deployment "
                        f"{target.get('name', '<unnamed>')!r} was not found"
                    )

        if kind == "PodDisruptionBudget":
            selector = ((spec.get("selector") or {}).get("matchLabels") or {})
            matches = any(
                dep_namespace == namespace
                and selector_matches(
                    ((((dep.get("spec") or {}).get("template") or {}).get("metadata") or {}).get(
                        "labels"
                    ) or {}),
                    spec.get("selector") or {},
                )
                for (dep_namespace, _), dep in deployments.items()
            )
            if not (selector or (spec.get("selector") or {}).get("matchExpressions")) or not matches:
                errors.append(
                    f"{namespace}/{name}: PDB selector must match a Deployment in the same namespace"
                )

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
