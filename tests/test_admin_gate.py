"""管理员审批校验的回归测试。

对应 issue #1：`_check_admin` 与 `tool_sudo_request` 的管理员判断都写成
`if admins and ...`，admins_id 未配置（空列表）时整个判断被短路放行，
形成"谁都能发起、谁都能批"的 fail-open 链路，root 执行权限对全体群成员开放。

修复后的预期行为（fail-closed，与审核拒绝、审批超时等其它失败路径一致）：
- 未配置 admins_id：审批端拒绝所有人并审计 no_admin_configured；
  发起端也直接拒绝，不弹审批卡；
- 已配置 admins_id：非管理员不能批（原有行为不变）；
- approver_umo 只决定审批卡发到哪，审批权始终来自 admins_id。
"""

import json

import pytest

from conftest import plugin_module


class FakeContext:
    def __init__(self, admins_id):
        self.astrbot_config = {"admins_id": admins_id}


class FakeEvent:
    """记录 send 调用的假事件，get_sender_id 可指定。"""

    def __init__(self, sender_id):
        self.sender_id = str(sender_id)
        self.sent = []

    def get_sender_id(self):
        return self.sender_id

    async def send(self, chain):
        texts = [getattr(c, "text", "") for c in chain.chain]
        self.sent.append("".join(texts))


@pytest.fixture()
def make_plugin(tmp_path, monkeypatch):
    """把插件的数据目录指到 tmp，再按给定 admins_id 实例化插件。"""

    def _make(admins_id, approver_umo=""):
        mod = plugin_module
        monkeypatch.setattr(mod, "DATA", tmp_path / "data")
        monkeypatch.setattr(mod, "SECRET", tmp_path / "data" / "secret.enc")
        monkeypatch.setattr(mod, "KEYFILE", tmp_path / "data" / "key.bin")
        monkeypatch.setattr(mod, "AUDIT", tmp_path / "data" / "audit.jsonl")
        monkeypatch.setattr(mod, "TICKETS", tmp_path / "data" / "tickets")
        monkeypatch.setattr(mod, "JOBS", tmp_path / "data" / "jobs")
        return mod.SudoGate(
            context=FakeContext(admins_id),
            config={"approver_umo": approver_umo},
        )

    return _make


def read_audit(make_plugin, tmp_path):
    path = tmp_path / "data" / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# _check_admin：审批端 fail-closed
# ---------------------------------------------------------------------------

async def test_check_admin_rejects_everyone_when_no_admins_configured(make_plugin, tmp_path):
    plugin = make_plugin(admins_id=[])
    event = FakeEvent(sender_id=100)

    assert await plugin._check_admin(event, "r1", {"command": "apt update"}) is False
    assert any("尚未配置管理员" in t for t in event.sent)
    decisions = [a["decision"] for a in read_audit(make_plugin, tmp_path)]
    assert "no_admin_configured" in decisions


async def test_check_admin_rejects_non_admin(make_plugin, tmp_path):
    plugin = make_plugin(admins_id=[100])
    event = FakeEvent(sender_id=200)

    assert await plugin._check_admin(event, "r1", {"command": "apt update"}) is False
    assert any("只有管理员能批" in t for t in event.sent)
    decisions = [a["decision"] for a in read_audit(make_plugin, tmp_path)]
    assert "non_admin_click" in decisions


async def test_check_admin_accepts_configured_admin(make_plugin, tmp_path):
    plugin = make_plugin(admins_id=[100])
    event = FakeEvent(sender_id=100)

    assert await plugin._check_admin(event, "r1", {"command": "apt update"}) is True
    assert event.sent == []


async def test_check_admin_rejects_admin_id_type_mismatch(make_plugin):
    """admins_id 里配置的是 int、sender 是 str，按字符串归一后应能对上。"""
    plugin = make_plugin(admins_id=[100])
    event = FakeEvent(sender_id="100")

    assert await plugin._check_admin(event, "r1", {"command": "apt update"}) is True


# ---------------------------------------------------------------------------
# tool_sudo_request：发起端 fail-closed
# ---------------------------------------------------------------------------

async def test_tool_request_rejected_when_no_admins_configured(make_plugin, monkeypatch):
    plugin = make_plugin(admins_id=[])
    monkeypatch.setattr(plugin, "_password", lambda: "pw")

    async def _no_review(*_a, **_k):  # 审核模型不应该被触达
        raise AssertionError("未配置管理员时不应进入审核与发卡流程")

    monkeypatch.setattr(plugin, "_review", _no_review)
    result = await plugin.tool_sudo_request(FakeEvent(sender_id=100), "apt update")

    assert "admins_id" in result
    assert "不受理" in result


async def test_tool_request_no_admins_with_approver_still_rejected(make_plugin, monkeypatch):
    """approver_umo 只决定卡片发到哪，审批权来自 admins_id；两者叠加也必须拒绝。"""
    plugin = make_plugin(admins_id=[], approver_umo="aiocloud:FriendMessage:100")
    monkeypatch.setattr(plugin, "_password", lambda: "pw")

    async def _no_review(*_a, **_k):
        raise AssertionError("未配置管理员时不应进入审核与发卡流程")

    monkeypatch.setattr(plugin, "_review", _no_review)
    result = await plugin.tool_sudo_request(FakeEvent(sender_id=100), "apt update")

    assert "不受理" in result


async def test_tool_request_non_admin_rejected_without_approver(make_plugin, monkeypatch):
    plugin = make_plugin(admins_id=[100])
    monkeypatch.setattr(plugin, "_password", lambda: "pw")

    async def _no_review(*_a, **_k):
        raise AssertionError("非管理员且未配 approver_umo 时不应进入审核与发卡流程")

    monkeypatch.setattr(plugin, "_review", _no_review)
    result = await plugin.tool_sudo_request(FakeEvent(sender_id=200), "apt update")

    assert "没法批" in result


async def test_tool_request_admin_without_approver_reaches_card(make_plugin, monkeypatch):
    plugin = make_plugin(admins_id=[100])
    monkeypatch.setattr(plugin, "_password", lambda: "pw")

    async def _review(command, reason, event):
        return {"verdict": "allow", "risk": "low", "reasons": []}

    requested = {}

    async def _request(event, rid, command, review):
        requested["event"] = event
        return "approve"

    monkeypatch.setattr(plugin, "_review", _review)
    monkeypatch.setattr(plugin, "_request", _request)
    result = await plugin.tool_sudo_request(FakeEvent(sender_id=100), "apt update")

    assert "已同意" in result
    assert requested["event"].get_sender_id() == "100"


async def test_tool_request_non_admin_with_approver_reaches_card(make_plugin, monkeypatch):
    """README 既有设计：配了 approver_umo 时非管理员会话也可以发起，审批权在审批端把关。"""
    plugin = make_plugin(admins_id=[100], approver_umo="aiocloud:FriendMessage:100")
    monkeypatch.setattr(plugin, "_password", lambda: "pw")

    async def _review(command, reason, event):
        return {"verdict": "allow", "risk": "low", "reasons": []}

    async def _request(event, rid, command, review):
        return "approve"

    monkeypatch.setattr(plugin, "_review", _review)
    monkeypatch.setattr(plugin, "_request", _request)
    result = await plugin.tool_sudo_request(FakeEvent(sender_id=200), "apt update")

    assert "已同意" in result
