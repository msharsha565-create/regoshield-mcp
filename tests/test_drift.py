import pytest
import yaml

from regoshield_mcp.errors import RegoShieldError


async def test_finds_regression_and_ignores_server_fields(shield, example):
    result = await shield.detect_drift(
        example("secure-deployment.yaml"), example("live-drifted.yaml")
    )
    assert result["status"] == "security_regression"
    assert {v["id"] for v in result["security_regressions"]} == {"RS001", "RS004"}
    [drifted] = result["drifted"]
    assert {c["path"] for c in drifted["changed"]} == {
        "/spec/replicas",
        "/spec/template/spec/containers/[name=api]/securityContext/allowPrivilegeEscalation",
    }
    assert drifted["removed"] == []


async def test_same_manifest_is_in_sync(shield, example):
    text = example("insecure-deployment.yaml")
    result = await shield.detect_drift(text, text)
    assert result["status"] == "in_sync"
    assert result["security_regressions"] == []


async def test_api_defaults_alone_are_only_additions(shield, example):
    live = yaml.safe_load(example("secure-deployment.yaml"))
    live["spec"]["template"]["spec"]["dnsPolicy"] = "ClusterFirst"
    result = await shield.detect_drift(example("secure-deployment.yaml"), yaml.safe_dump(live))
    assert result["status"] == "only_additions"


async def test_container_order_is_not_drift(shield):
    def pod(names):
        return yaml.safe_dump(
            {
                "kind": "Pod",
                "metadata": {"name": "p"},
                "spec": {"containers": [{"name": n, "image": n} for n in names]},
            }
        )

    assert (await shield.detect_drift(pod("ab"), pod("ba")))["status"] == "in_sync"


async def test_missing_and_extra_resources(shield, example):
    result = await shield.detect_drift(
        example("secure-deployment.yaml"), example("insecure-deployment.yaml")
    )
    assert result["missing_from_live"] == ["Deployment/shop/api"]
    assert result["not_in_baseline"] == ["Deployment/shop/web"]
    assert result["status"] == "security_regression"


async def test_duplicates_are_rejected(shield, example):
    text = example("secure-deployment.yaml")
    with pytest.raises(RegoShieldError, match="twice"):
        await shield.detect_drift(f"{text}---\n{text}", text)
