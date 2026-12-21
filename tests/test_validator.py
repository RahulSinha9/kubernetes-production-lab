from pathlib import Path

import yaml

from k8s_lab.validator import load_documents, validate_documents, validate_deployment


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
