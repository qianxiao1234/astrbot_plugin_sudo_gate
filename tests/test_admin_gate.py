"""管理员审批校验（fail-closed 语义）的测试。

对应 issue：admins_id 为空时 `_check_admin` 与 `tool_sudo_request`
整体跳过校验，任意群成员都能完成审批。修复后：未配置管理员一律拒绝，
审批人必须来自已配置的管理员列表。
"""

import json

import pytest

from conftest import FakeMessageChain, load_plugin_module

main = load_plugin_module()


class FakeEvent:
    def __init__(self, sender_id, umo="aiocqhttp:GroupMessage:12345-67890"):
        self.sender_id = sender_id
        self.unified_msg_origin = umo
        self.sent = []

    def get_sender_id(self):
        return self.sender_id

    async def send(self, chain):
        self.sent.append(chain)


class FakeContext:
    def __init__(self, admins_id):
        self.astrbot_config = {"admins_id": admins_id}


def sent_text(event) -> str:
    out = []
    for chain in event.sent:
        for comp in getattr(chain, "chain", []):
            out.append(str(getattr(comp, "text", comp)))
    return "".join(out)


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    """把插件的数据文件指到临时目录，避免污染仓库工作区。"""
    data = tmp_path / "plugin_data"
    monkeypatch.setattr(main, "DATA", data)
    monkeypatch.setattr(main, "TICKETS", data / "tickets")
    monkeypatch.setattr(main, "JOBS", data / "jobs")
    monkeypatch.setattr(main, "AUDIT", data / "audit.jsonl")
    monkeypatch.setattr(main, "SECRET", data / "secret.enc")
    monkeypatch.setattr(main, "KEYFILE", data / "key.bin")
    return main.SudoGate(FakeContext(admins_id=[]), {})


def audit_decisions(plugin) -> list[str]:
    if not main.AUDIT.exists():
        return []
    return [json.loads(line)["decision"] for line in main.AUDIT.read_text().splitlines()]


@pytest.mark.asyncio
async def test_check_admin_denies_when_no_admins_configured(plugin):
    """未配置 admins_id 时审批必须拒绝（fail-closed），而不是放行。"""
    event = FakeEvent(sender_id="999")
    ok = await plugin._check_admin(event, "rid1", {"command": "ls"})

    assert ok is False
    assert "尚未配置管理员" in sent_text(event)
    assert audit_decisions(plugin) == ["no_admin_configured"]


@pytest.mark.asyncio
async def test_check_admin_denies_non_admin_click(plugin):
    event = FakeEvent(sender_id="999")
    plugin.context = FakeContext(admins_id=["100"])
    ok = await plugin._check_admin(event, "rid1", {"command": "ls"})

    assert ok is False
    assert "只有管理员能批这条" in sent_text(event)
    assert audit_decisions(plugin) == ["non_admin_click"]


@pytest.mark.asyncio
async def test_check_admin_allows_configured_admin(plugin):
    plugin.context = FakeContext(admins_id=["100"])
    event = FakeEvent(sender_id="100")
    ok = await plugin._check_admin(event, "rid1", {"command": "ls"})

    assert ok is True
    assert event.sent == []


@pytest.mark.asyncio
async def test_tool_request_refuses_when_no_admins_configured(plugin, monkeypatch):
    """发起端同样 fail-closed：没配管理员就不该创建审批请求。"""
    monkeypatch.setattr(plugin, "_password", lambda: "test-password")
    event = FakeEvent(sender_id="100")  # 即使是管理员本人发起也一样拒绝
    result = await plugin.tool_sudo_request(event, command="ls", reason="测试")

    assert "尚未配置管理员" in result
    assert audit_decisions(plugin) == []


@pytest.mark.asyncio
async def test_tool_request_refuses_non_admin_without_approver(plugin, monkeypatch):
    plugin.context = FakeContext(admins_id=["100"])
    monkeypatch.setattr(plugin, "_password", lambda: "test-password")
    event = FakeEvent(sender_id="999")
    result = await plugin.tool_sudo_request(event, command="ls", reason="测试")

    assert "管理员也不在场" in result


@pytest.mark.asyncio
async def test_tool_request_gate_passes_for_admin(plugin, monkeypatch):
    """管理员发起时应通过门槛进入审核流程（用假审核避免外部调用）。"""
    plugin.context = FakeContext(admins_id=["100"])
    monkeypatch.setattr(plugin, "_password", lambda: "test-password")
    monkeypatch.setattr(
        plugin,
        "_review",
        _fake_review,
    )
    event = FakeEvent(sender_id="100")
    result = await plugin.tool_sudo_request(event, command="ls", reason="测试")

    # 走到了审核环节并拿到拒绝结论，说明管理员门槛已通过
    assert "审核没放行" in result


async def _fake_review(command, reason, event):
    return {"verdict": "deny", "risk": "high", "reasons": ["测试"], "safer": ""}
