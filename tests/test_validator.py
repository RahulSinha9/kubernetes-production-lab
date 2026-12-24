from pathlib import Path

import yaml

from k8s_lab.validator import load_documents, validate_deployment, validate_documents


def test_example_manifest_passes_policy_checks() -> None:
    documents = load_documents(Path("k8s/production.yaml"))
    assert validate_documents(documents) == []


def test_deployment_requires_multiple_replicas() -> None:
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "api"},
        "spec": {"replicas": 1, "template": {"spec": {"containers": [{}]}}},
    }
    errors = validate_deployment(deployment)
    assert any("at least 2 replicas" in error for error in errors)


def test_document_collection_requires_deployment() -> None:
    assert "manifest collection must contain at least one Deployment" in validate_documents(
        [{"apiVersion": "v1", "kind": "Service"}]
    )


def test_yaml_loader_ignores_empty_documents(tmp_path: Path) -> None:
    manifest = tmp_path / "empty-doc.yaml"
    manifest.write_text("---\napiVersion: v1\nkind: Namespace\n---\n", encoding="utf-8")
    assert len(load_documents(manifest)) == 1


def test_validator_reports_missing_hardening_controls() -> None:
    document = yaml.safe_load(
        """
kind: Deployment
metadata:
  name: weak-api
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: api
          image: example/api:latest
"""
    )
    errors = validate_deployment(document)
    assert any("explicit version tag or image digest" in error for error in errors)
    assert any("read-only" in error for error in errors)
    assert any("readinessProbe" in error for error in errors)


def test_deployment_selector_must_match_pod_labels() -> None:
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "api"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {
                "metadata": {"labels": {"app": "other"}},
                "spec": {"containers": [{}]},
            },
        },
    }
    errors = validate_deployment(deployment)
    assert any("pod-template labels must satisfy" in error for error in errors)


def test_document_collection_checks_service_account_and_hpa_targets() -> None:
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {
                "metadata": {"labels": {"app": "api"}},
                "spec": {"serviceAccountName": "missing", "containers": [{}]},
            },
        },
    }
    hpa = {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {"scaleTargetRef": {"kind": "Deployment", "name": "typo"}},
    }
    errors = validate_documents([deployment, hpa])
    assert any("ServiceAccount 'missing' is missing" in error for error in errors)
    assert any("HPA target Deployment 'typo' was not found" in error for error in errors)


def test_pdb_selector_must_match_a_deployment() -> None:
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {"metadata": {"labels": {"app": "api"}}, "spec": {"containers": [{}]}},
        },
    }
    pdb = {
        "kind": "PodDisruptionBudget",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {"selector": {"matchLabels": {"app": "worker"}}},
    }
    errors = validate_documents([deployment, pdb])
    assert any("PDB selector must match a Deployment" in error for error in errors)


def test_service_account_must_disable_automatic_token_mounting() -> None:
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {
                "metadata": {"labels": {"app": "api"}},
                "spec": {
                    "serviceAccountName": "api",
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [{
                        "name": "api",
                        "image": "example/api:1.0",
                        "securityContext": {
                            "runAsNonRoot": True,
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "64Mi"},
                            "limits": {"cpu": "200m", "memory": "128Mi"},
                        },
                        "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8080}},
                        "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
                    }],
                },
            },
        },
    }
    service_account = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "api", "namespace": "apps"},
    }
    errors = validate_documents([deployment, service_account])
    assert any("ServiceAccount must disable automatic token mounting" in error for error in errors)


def test_pdb_selector_supports_match_expressions_against_pod_labels() -> None:
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {
                "metadata": {"labels": {"app": "api", "tier": "backend", "environment": "prod"}},
                "spec": {"containers": [{}]},
            },
        },
    }
    pdb = {
        "kind": "PodDisruptionBudget",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "selector": {
                "matchExpressions": [
                    {"key": "tier", "operator": "In", "values": ["backend", "worker"]},
                    {"key": "environment", "operator": "NotIn", "values": ["dev"]},
                    {"key": "app", "operator": "Exists"},
                    {"key": "legacy", "operator": "DoesNotExist"},
                ]
            }
        },
    }

    errors = validate_documents([deployment, pdb])
    assert not any("PDB selector must match a Deployment" in error for error in errors)


def test_pdb_selector_expression_must_match_pod_template_labels() -> None:
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "api"}},
            "template": {"metadata": {"labels": {"app": "api", "tier": "backend"}}, "spec": {"containers": [{}]}},
        },
    }
    pdb = {
        "kind": "PodDisruptionBudget",
        "metadata": {"name": "api", "namespace": "apps"},
        "spec": {
            "selector": {
                "matchExpressions": [
                    {"key": "tier", "operator": "In", "values": ["frontend"]}
                ]
            }
        },
    }

    errors = validate_documents([deployment, pdb])
    assert any("PDB selector must match a Deployment" in error for error in errors)
