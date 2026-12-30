import json

import pytest
import yaml

from regoshield_mcp.errors import RegoShieldError
from regoshield_mcp.service import RegoShield

SERVICE = "kind: Service\nmetadata: {name: s}\nspec: {}\n"


async def test_validate_secure(shield, example):
    result = await shield.validate(example("secure-deployment.yaml"))
    assert result["summary"] == {"status": "pass", "checked": 1, "violations": 0}


async def test_validate_insecure_sorted_by_severity(shield, example):
    result = await shield.validate(example("insecure-deployment.yaml"))
    violations = result["resources"][0]["violations"]
    assert result["summary"]["status"] == "fail"
    assert {"RS001", "RS002", "RS007", "RS009", "RS010"} <= {v["id"] for v in violations}
    severities = [v["severity"] for v in violations]
    assert severities == sorted(severities, key=["high", "medium"].index)


async def test_non_workloads_are_not_a_pass(shield):
    result = await shield.validate(SERVICE)
    assert result["summary"]["status"] == "nothing_checked"
    assert result["not_checked"] == ["Service/default/s"]


async def test_kind_list_is_expanded(shield, example):
    items = [yaml.safe_load(example("insecure-deployment.yaml"))]
    result = await shield.validate(json.dumps({"kind": "List", "items": items}))
    assert result["summary"]["status"] == "fail"


async def test_mutate_leaves_only_human_decisions(shield, example):
    result = await shield.mutate(example("insecure-deployment.yaml"))
    assert {v["id"] for v in result["needs_manual_fix"]} == {"RS009", "RS010"}
    assert result["after"]["violations"] < result["before"]["violations"]
    again = await shield.mutate(result["manifest"])
    assert not again["changed"]
    assert again["manifest"] == result["manifest"]


async def test_mutate_keeps_other_documents(shield, example):
    result = await shield.mutate(example("insecure-deployment.yaml") + "---\n" + SERVICE)
    assert list(yaml.safe_load_all(result["manifest"]))[1] == yaml.safe_load(SERVICE)


@pytest.mark.parametrize(
    "text", ["", "a: [", "- 1", "just text", "kind: 5", "kind: List\nitems: [3]"]
)
async def test_bad_manifests_are_rejected(shield, text):
    with pytest.raises(RegoShieldError):
        await shield.validate(text)


async def test_alias_bomb_is_rejected(shield):
    lines = ["a0: &a0 [x,x,x,x,x,x,x,x,x,x]"]
    lines += [f"a{i}: &a{i} [{','.join([f'*a{i - 1}'] * 10)}]" for i in range(1, 9)]
    with pytest.raises(RegoShieldError, match="too many"):
        await shield.validate("kind: Pod\n" + "\n".join(lines))


async def test_missing_opa_is_a_clear_error(make):
    with pytest.raises(RegoShieldError, match="Install OPA"):
        await RegoShield(make(opa_bin="/no/such/opa")).validate(SERVICE)


async def test_empty_policy_folder_never_passes(make, tmp_path, example):
    with pytest.raises(RegoShieldError, match="no decision"):
        await RegoShield(make(policy_dir=tmp_path)).validate(example("secure-deployment.yaml"))


async def test_policies_pass_their_own_tests(shield):
    result = await shield.opa.test_policies()
    assert result["passed"], result["output"]


async def test_policy_folder_without_tests_does_not_pass(make, tmp_path):
    (tmp_path / "a.rego").write_text("package a\n\nx := 1\n")
    assert not (await RegoShield(make(policy_dir=tmp_path)).opa.test_policies())["passed"]
