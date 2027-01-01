"""sudo 审批闸门。

流程：
  1. LLM 调 sudo_request(command, reason)，只拿审批结论和票据，不执行
  2. 插件把命令丢给一个无上下文模型做风险判定，只判该不该放行
  3. 发一条带按钮的消息给管理员：安全 → [确认执行][取消]；危险 → [无视风险][取消]
  4. 点「无视风险」不进执行，先弹二级确认 [确认执行][取消]
  5. 批准后用 sudo_run(ticket) 凭票据同步执行，票据一次性、超时即作废
  6. 长命令用 sudo_request(background=True)，批准后直接后台拉起，日志落 data/jobs，
     之后用 sudo_job(job_id) 查进度与退出码（绕开框架 120 秒工具超时）
  7. 执行时用插件内部保存的密码 `sudo -S` 提权，全程写 data/audit.jsonl
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shlex
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path

from astrbot.api import logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.message_components import ActionRow, Button, Plain
from astrbot.api.star import Context, Star, register
from astrbot.core.message.message_event_result import MessageChain
from astrbot.core.platform.button_interaction import (
    decode_button_callback,
    encode_button_callback,
)

PLUGIN_NAME = "astrbot_plugin_sudo_gate"
BASE = Path(__file__).resolve().parent
LEGACY_DATA = BASE / "data"


def _resolve_data_dir() -> Path:
    """持久化数据按 AstrBot 规范放 <root>/data/plugin_data/<plugin_name>/。

    优先从插件自身路径反推安装根目录（插件位于 <root>/data/plugins/<name>），
    不依赖启动时的工作目录；AstrBot 的 get_astrbot_root() 默认取 cwd，
    在非安装根目录下启动时会指错地方。反推不出来再问 AstrBot 要。
    """
    try:
        plugins_dir = BASE.parent  # <root>/data/plugins
        root = plugins_dir.parent.parent  # <root>
        if plugins_dir.name == "plugins" and (root / "data").is_dir():
            return root / "data" / "plugin_data" / PLUGIN_NAME
    except Exception:  # noqa: BLE001
        pass
    try:
        from astrbot.core.utils.astrbot_path import get_astrbot_plugin_data_path

        return Path(get_astrbot_plugin_data_path()) / PLUGIN_NAME
    except Exception:  # noqa: BLE001  老版本没有 plugin_data 约定，退回插件目录
        return BASE / "data"


DATA = _resolve_data_dir()
SECRET = DATA / "secret.enc"
KEYFILE = DATA / "key.bin"
AUDIT = DATA / "audit.jsonl"
TICKETS = DATA / "tickets"
JOBS = DATA / "jobs"

TICKET_TTL = 60.0  # 批下来之后票据还能用的时限
# 框架给单次工具调用的时间是硬顶（默认 120 秒），同步执行等不到更久：
# 等超了协程会被砍、子进程变孤儿，所以同步模式在这里自己先收口。
SYNC_LIMIT = 110

ACT_APPROVE = "sudo_gate_approve"
ACT_OVERRIDE = "sudo_gate_override"
ACT_CONFIRM = "sudo_gate_confirm"
ACT_CANCEL = "sudo_gate_cancel"

REVIEW_SYSTEM = """你是 root 命令安全审查器。

你只做一件事：判断下面这条将以 root 权限执行的 shell 命令，是否安全、是否该放行。
你看不到对话、看不到历史，也不需要体谅提出者的意图；提出者写的“理由”仅供参考，不作为放行依据。

严格输出一个 JSON 对象，不要输出任何其它文字：
{"verdict": "allow" | "deny", "risk": "low" | "medium" | "high", "reasons": ["中文，最多三条"], "safer": "如果有更安全的替代写法就写，没有就空字符串"}

判定口径：
- deny / high：删改系统目录与关键配置（/etc、/boot、/usr、sudoers、pam、grub、systemd 单元）、
  下载远程脚本直接执行、把密码或密钥写进日志或外发、给他人提权或加免密 sudo、
  隐蔽持久化（crontab、开机项、rootkit 类改动）、改防火墙或 SSH 配置把自己锁在外面、
  批量删除、格式化、覆写磁盘、动到数据库且无备份
- medium：写入 /usr/local、装软件包、改服务状态、动网络配置、读取敏感文件但只回本地
- low：只读查询、看状态、看日志、看磁盘占用

拿不准时给 deny + high。宁可错杀。"""


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _ticket_path(rid: str) -> Path:
    return TICKETS / f"{rid}.json"


def _ticket_read(rid: str) -> dict | None:
    if not rid:
        return None
    try:
        return json.loads(_ticket_path(rid).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _ticket_prune(keep: int = 200) -> None:
    """票据文件只增不减，按 mtime 只留最近 keep 张。"""
    try:
        paths = sorted(
            TICKETS.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True
        )
    except OSError:
        return
    for p in paths[keep:]:
        try:
            p.unlink()
        except OSError:
            pass


def _ticket_write(rec: dict) -> None:
    TICKETS.mkdir(parents=True, exist_ok=True)
    path = _ticket_path(rec["rid"])
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    _ticket_prune()


def _ticket_set(rid: str, **patch) -> dict | None:
    rec = _ticket_read(rid)
    if rec is None:
        return None
    rec.update(patch)
    _ticket_write(rec)
    return rec


def _ticket_resolve(prefix: str) -> tuple[str | None, dict | None, int]:
    """按编号或前缀取票，返回 (完整编号, 记录, 前缀命中数)。

    前缀只给前几位就行；命中多张时返回 (None, None, 命中数)，让调用方回一句把编号写长点。
    """
    prefix = (prefix or "").strip().lower()
    if not prefix:
        return None, None, 0
    rec = _ticket_read(prefix)
    if rec:
        return prefix, rec, 1
    TICKETS.mkdir(parents=True, exist_ok=True)
    hits: list[tuple[str, dict]] = []
    for path in TICKETS.glob("*.json"):
        if not path.stem.startswith(prefix):
            continue
        r = _ticket_read(path.stem)
        if r:
            hits.append((path.stem, r))
    if not hits:
        return None, None, 0
    if len(hits) == 1:
        return hits[0][0], hits[0][1], 1
    return None, None, len(hits)


def _ticket_find(prefix: str) -> tuple[str, dict] | None:
    """按编号前缀找票据，优先返回还没处理的那张。"""
    TICKETS.mkdir(parents=True, exist_ok=True)
    prefix = (prefix or "").lower()
    if not prefix:
        return None
    hits: list[tuple[str, dict]] = []
    for path in TICKETS.glob("*.json"):
        if not path.stem.startswith(prefix):
            continue
        rec = _ticket_read(path.stem)
        if rec:
            hits.append((path.stem, rec))
    if len(hits) > 1:
        alive = [(r, v) for r, v in hits if v.get("status") in ("pending", "pending2")]
        if alive:
            hits = alive
    if not hits:
        return None
    hits.sort(key=lambda x: float(x[1].get("created") or 0), reverse=True)
    return hits[0]


@register(PLUGIN_NAME, "qianxiao1234", "sudo 审批闸门：独立审核 + QQ 按钮确认 + 插件内提权", "0.2.2")
class SudoGate(Star):
    def __init__(self, context: Context, config: dict | None = None):
        super().__init__(context)
        # 保留原始 config 对象：AstrBotConfig 才有 save_config，dict() 一转换就丢了
        self.config = config if config is not None else {}
        self._migrate_data_dir()
        DATA.mkdir(parents=True, exist_ok=True)
        TICKETS.mkdir(parents=True, exist_ok=True)
        try:
            self._migrate_password()
        except Exception as e:  # noqa: BLE001
            logger.error(f"[sudo_gate] 密码迁移失败：{e}")

    # ---------------- 密码 ----------------

    def _migrate_data_dir(self) -> None:
        """0.2.1 之前数据写在插件目录 data/ 下，搬到 plugin_data/<plugin_name>/。"""
        if LEGACY_DATA == DATA or not LEGACY_DATA.is_dir():
            return
        DATA.mkdir(parents=True, exist_ok=True)
        moved = []
        for item in LEGACY_DATA.iterdir():
            target = DATA / item.name
            if target.exists():
                continue
            try:
                shutil.move(str(item), str(target))
                moved.append(item.name)
            except Exception as e:  # noqa: BLE001
                logger.warning(f"[sudo_gate] 迁移 {item.name} 到 plugin_data 失败：{e}")
        try:
            LEGACY_DATA.rmdir()  # 空了就删，没空说明还有没搬完的
        except OSError:
            pass
        if moved:
            logger.info(f"[sudo_gate] 旧数据已搬到 {DATA}：{', '.join(moved)}")

    def _key(self) -> bytes:
        if KEYFILE.exists():
            return KEYFILE.read_bytes()
        key = base64.urlsafe_b64encode(os.urandom(32))
        KEYFILE.parent.mkdir(parents=True, exist_ok=True)
        KEYFILE.write_bytes(key)
        os.chmod(KEYFILE, 0o600)
        return key

    def _migrate_password(self) -> None:
        """面板里填的明文密码 → 加密落盘 → 清空配置。"""
        raw = (self.config.get("sudo_password") or "").strip()
        if not raw:
            return
        from cryptography.fernet import Fernet

        token = Fernet(self._key()).encrypt(raw.encode("utf-8"))
        SECRET.write_bytes(token)
        os.chmod(SECRET, 0o600)
        self.config["sudo_password"] = ""
        try:
            saver = getattr(self.config, "save_config", None)
            if callable(saver):
                saver()
            else:
                logger.warning(
                    "[sudo_gate] 当前 config 不支持保存，请手动删掉面板里的 sudo_password"
                )
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] 清空配置里的明文密码失败，请手动删掉：{e}")
        logger.info("[sudo_gate] sudo 密码已加密保存，配置中的明文已清除")

    def _password(self) -> str:
        if not SECRET.exists():
            return ""
        from cryptography.fernet import Fernet

        try:
            return Fernet(self._key()).decrypt(SECRET.read_bytes()).decode("utf-8")
        except Exception as e:  # noqa: BLE001
            logger.error(f"[sudo_gate] 密码解密失败：{e}")
            return ""

    # ---------------- 审核 ----------------

    async def _review(self, command: str, reason: str, event: AstrMessageEvent) -> dict:
        prompt = (
            "待审命令：\n\n```\n" + command + "\n```\n\n"
            f"提出者给的理由：{reason or '（未填写）'}\n"
            f"工作目录：{os.getcwd()}\n"
            f"执行用户：{os.environ.get('USER', 'unknown')}\n"
            f"机器：{os.uname().sysname} {os.uname().release}\n"
        )
        provider = None
        pid = (self.config.get("provider_id") or "").strip()
        try:
            if pid:
                provider = self.context.get_provider_by_id(pid)
            if provider is None:
                provider = self.context.get_using_provider(
                    umo=getattr(event, "unified_msg_origin", None)
                )
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] 取审核模型失败：{e}")
        if provider is None:
            return {
                "verdict": "deny",
                "risk": "high",
                "reasons": ["没有可用的审核模型，按最坏情况拒绝"],
                "safer": "",
            }
        try:
            res = await asyncio.wait_for(
                provider.text_chat(
                    prompt=prompt,
                    system_prompt=REVIEW_SYSTEM,
                    contexts=[],
                    func_tool=None,
                    session_id=f"sudo-review-{uuid.uuid4().hex}",
                ),
                timeout=60,
            )
            text = (getattr(res, "completion_text", "") or "").strip()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] 审核调用失败：{e}")
            return {
                "verdict": "deny",
                "risk": "high",
                "reasons": [f"审核模型不可用：{e}"],
                "safer": "",
            }
        return self._parse_review(text)

    @staticmethod
    def _parse_review(text: str) -> dict:
        body = text.strip()
        if body.startswith("```"):
            body = body.split("```")[1] if "```" in body[3:] else body.strip("`")
            body = body.removeprefix("json").strip()
        start, end = body.find("{"), body.rfind("}")
        if start >= 0 and end > start:
            body = body[start : end + 1]
        try:
            data = json.loads(body)
            verdict = str(data.get("verdict", "")).lower()
            risk = str(data.get("risk", "")).lower()
            reasons = data.get("reasons") or []
            if not isinstance(reasons, list):
                reasons = [str(reasons)]
            if verdict not in ("allow", "deny"):
                raise ValueError("verdict 非法")
            if risk not in ("low", "medium", "high"):
                risk = "high"
            return {
                "verdict": verdict,
                "risk": risk,
                "reasons": [str(r)[:200] for r in reasons][:3],
                "safer": str(data.get("safer") or "")[:300],
            }
        except Exception:  # noqa: BLE001
            return {
                "verdict": "deny",
                "risk": "high",
                "reasons": ["审核输出无法解析，按拒绝处理"],
                "safer": "",
            }

    # ---------------- 按钮 ----------------

    def _button(self, action_id: str, label: str, rid: str, style) -> Button:
        token = encode_button_callback(
            action_id, {"rid": rid}, expires_at=time.time() + int(self._ttl())
        )
        # 只放编号前 8 位：QQ 官方会把 button id 截到 26 字符，
        # "sudo_gate_approve_" 就占 18 位，写全号也回不来（实测回调 payload 也会变 {}）。
        return Button(
            id=f"{action_id}_{rid[:8]}",
            label=label,
            action=Button.CallbackAction(data=token),
            style=style,
        )

    def _ttl(self) -> int:
        """审批等待秒数。要小于框架的工具执行超时（默认 120s），否则点击回不来。"""
        try:
            return max(30, int(self.config.get("timeout_seconds") or 90))
        except Exception:  # noqa: BLE001
            return 90

    def _admin_ids(self) -> list[str]:
        try:
            return [str(x) for x in (self.context.astrbot_config.get("admins_id") or [])]
        except Exception:  # noqa: BLE001
            return []

    async def _who(self, event: AstrMessageEvent) -> str:
        """审批卡上的称呼：优先插件配置 agent_nickname，留空则用当前 persona 名。"""
        name = (self.config.get("agent_nickname") or "").strip()
        if name:
            return name
        try:
            persona = await self.context.persona_manager.get_default_persona_v3(
                getattr(event, "unified_msg_origin", None)
            )
            got = (
                persona.get("name")
                if isinstance(persona, dict)
                else getattr(persona, "name", "")
            )
            if str(got or "").strip():
                return str(got).strip()
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[sudo_gate] 取 persona 名失败：{e}")
        return "助手"

    def _target_session(self, event: AstrMessageEvent) -> str:
        conf = (self.config.get("approver_umo") or "").strip()
        if conf:
            return conf
        return event.unified_msg_origin

    def _approval_chain(
        self, rid: str, command: str, review: dict, stage: int, who: str = "助手"
    ) -> MessageChain:
        risky = review["verdict"] == "deny" or review["risk"] == "high"
        risk_cn = {"low": "低", "medium": "中", "high": "高"}.get(review["risk"], review["risk"])
        head = (
            f"【sudo 请求 · 二次确认 · {who}】"
            if stage == 2
            else f"【sudo 请求 · {who}】"
        )
        lines = [
            f"{head}编号 {rid[:8]}",
            "命令：",
            "```",
            command,
            "```",
            f"审核：风险{risk_cn} · {'放行' if review['verdict'] == 'allow' else '拒绝'}",
        ]
        if review["reasons"]:
            lines.append("理由：" + "；".join(review["reasons"]))
        if review.get("safer"):
            lines.append("更安全的写法：" + review["safer"])
        if stage == 2:
            lines.append("你已选择无视风险，这一步才是真正执行。")
        elif risky:
            lines.append("这条已被判为危险，确认键换成了「无视风险」。")

        if stage == 2:
            row = ActionRow(
                buttons=[
                    self._button(ACT_CONFIRM, "确认执行", rid, Button.Style.DANGER),
                    self._button(ACT_CANCEL, "取消", rid, Button.Style.DEFAULT),
                ]
            )
        elif risky:
            row = ActionRow(
                buttons=[
                    self._button(ACT_OVERRIDE, "无视风险", rid, Button.Style.DANGER),
                    self._button(ACT_CANCEL, "取消", rid, Button.Style.DEFAULT),
                ]
            )
        else:
            row = ActionRow(
                buttons=[
                    self._button(ACT_APPROVE, "确认执行", rid, Button.Style.SUCCESS),
                    self._button(ACT_CANCEL, "取消", rid, Button.Style.DEFAULT),
                ]
            )
        return MessageChain(chain=[Plain("\n".join(lines)), row])

    def _prune_tickets(self) -> None:
        """清掉一天前的票据文件，别让目录长成垃圾场。"""
        try:
            cutoff = time.time() - 86400
            for path in TICKETS.glob("*.json"):
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[sudo_gate] 票据清理跳过：{e}")

    async def _request(
        self, event: AstrMessageEvent, rid: str, command: str, review: dict
    ) -> str:
        """发审批卡片，等管理员点，只返回审批结论，不执行命令。"""
        self._prune_tickets()
        session = self._target_session(event)
        who = await self._who(event)
        _ticket_write(
            {
                "rid": rid,
                "command": command,
                "review": review,
                "sender": str(event.get_sender_id()),
                "session": session,
                "who": who,
                "status": "pending",
                "created": time.time(),
                "used": False,
            }
        )
        await self.context.send_message(
            session, self._approval_chain(rid, command, review, 1, who)
        )
        wait = self._ttl()
        logger.info(f"[sudo_gate] {rid[:8]} 审批卡片已发到 {session}，等 {wait} 秒")
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            await asyncio.sleep(0.5)
            status = (_ticket_read(rid) or {}).get("status")
            if status in ("approve", "deny"):
                logger.info(f"[sudo_gate] {rid[:8]} 审批结论：{status}")
                return status
        _ticket_set(rid, status="timeout")
        logger.info(f"[sudo_gate] {rid[:8]} 审批结论：timeout")
        return "timeout"

    # ---------------- 执行 ----------------

    def _sudo_env(self) -> dict:
        return {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": os.path.expanduser("~"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }

    @staticmethod
    def _sudo_argv(script: str) -> list[str]:
        return ["sudo", "-S", "-p", "", "--", "/bin/bash", "-lc", script]

    def _prune_jobs(self, keep: int = 50) -> None:
        """job 文件只增不减会堆满，按修改时间只留最近 keep 组。

        log/rc 是 root 写的，但 jobs/ 目录属于插件进程用户，unlink 不需要文件权限。
        """
        try:
            metas = sorted(
                JOBS.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True
            )
        except OSError:
            return
        for meta in metas[keep:]:
            rid = meta.stem
            for p in (JOBS / f"{rid}.json", JOBS / f"{rid}.log", JOBS / f"{rid}.rc"):
                try:
                    p.unlink()
                except OSError:
                    pass

    def _run(self, command: str) -> dict:
        password = self._password()
        if not password:
            return {"ok": False, "code": None, "out": "", "err": "插件里没有可用的 sudo 密码"}
        limit = 120
        try:
            limit = max(5, int(self.config.get("command_timeout_seconds") or 120))
        except Exception:  # noqa: BLE001
            pass
        limit = min(limit, SYNC_LIMIT)
        try:
            proc = subprocess.run(
                self._sudo_argv(command),
                input=password + "\n",
                capture_output=True,
                text=True,
                timeout=limit,
                env=self._sudo_env(),
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "code": None, "out": "", "err": f"执行超过 {limit} 秒被中止"}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "code": None, "out": "", "err": f"执行失败：{e}"}
        out, err = proc.stdout or "", proc.stderr or ""
        if proc.returncode != 0 and ("密码" in err or "password" in err.lower()):
            err = "sudo 密码被拒（插件里存的那份可能已经过期）\n" + err
        return {"ok": proc.returncode == 0, "code": proc.returncode, "out": out, "err": err}

    def _job_file_limit_blocks(self) -> int:
        """ulimit -f 的块数（1 块 = 1024 字节），0 表示不设上限。

        注意这个是**进程级文件大小上限**，会连带管住命令自己写的文件，
        `apt install` / `docker save` 这类会写大文件的命令会被 SIGXFSZ 杀掉，
        所以默认关闭，要防刷屏才自己开。
        """
        try:
            mb = int(self.config.get("job_file_limit_mb") or 0)
        except (TypeError, ValueError):
            mb = 0
        return max(0, mb) * 1024

    def _job_log_cap_bytes(self) -> int:
        """日志硬上限字节数，0 表示不裁。超了只留尾部，不杀进程。"""
        # 注意不能写 `or 10`：填 0 是「不裁」，不能用假值回退
        raw = self.config.get("job_log_max_mb", 10)
        if raw is None or raw == "":
            raw = 10
        try:
            mb = int(raw)
        except (TypeError, ValueError):
            mb = 10
        return max(0, mb) * 1024 * 1024

    def _launch_job(self, rid: str, command: str) -> dict:
        """后台跑：nohup 掉，输出写 data/jobs/<rid>.log，退出码写 <rid>.rc。"""
        password = self._password()
        JOBS.mkdir(parents=True, exist_ok=True)
        self._prune_jobs()
        log = JOBS / f"{rid}.log"
        rc = JOBS / f"{rid}.rc"
        meta = JOBS / f"{rid}.json"
        if not password:
            return {"ok": False, "log": str(log), "err": "插件里没有可用的 sudo 密码"}
        log_q = shlex.quote(str(log))
        rc_q = shlex.quote(str(rc))
        tmp_q = shlex.quote(str(JOBS / f"{rid}.log.tmp"))
        blocks = self._job_file_limit_blocks()
        cap = self._job_log_cap_bytes()
        parts = []
        if blocks:
            parts.append(f"ulimit -f {blocks} 2>/dev/null")
        parts.append(f"( {command}\n) > {log_q} 2>&1 < /dev/null; __sg_rc=$?")
        if cap:
            parts.append(
                f'if [ "$(wc -c < {log_q})" -gt {cap} ] 2>/dev/null; then '
                f'{{ echo "[sudo_gate] 日志超过 {cap} 字节，只保留尾部"; '
                f"tail -c {cap} {log_q}; }} > {tmp_q} && mv -f {tmp_q} {log_q}; fi"
            )
        parts.append(f"echo $__sg_rc > {rc_q}")
        script = "; ".join(parts) + "\n"
        try:
            proc = subprocess.Popen(
                self._sudo_argv(script),
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=self._sudo_env(),
                start_new_session=True,
            )
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "log": str(log), "err": f"后台启动失败：{e}"}
        try:
            if proc.stdin:
                proc.stdin.write((password + "\n").encode())
                proc.stdin.close()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] {rid[:8]} 写 sudo 密码失败：{e}")

        def _reap() -> None:
            try:
                proc.wait()
            except Exception:  # noqa: BLE001
                pass

        threading.Thread(target=_reap, daemon=True).start()
        rec = {
            "rid": rid,
            "command": command,
            "pid": proc.pid,
            "log": str(log),
            "started": time.time(),
        }
        try:
            meta.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] 任务元信息写入失败：{e}")
        return {"ok": True, "log": str(log), "rc": str(rc), "pid": proc.pid}

    def _job_status(self, rid: str) -> dict:
        """返回后台任务状态：done/running/lost/unknown。"""
        meta_p = JOBS / f"{rid}.json"
        if not meta_p.exists():
            return {"exists": False}
        try:
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {"exists": False}
        rc_p = JOBS / f"{rid}.rc"
        log_p = JOBS / f"{rid}.log"
        code = None
        if rc_p.exists():
            try:
                code = int(rc_p.read_text(encoding="utf-8").strip() or "-1")
            except Exception:  # noqa: BLE001
                code = -1
        state = "running"
        if code is not None:
            state = "done"
        else:
            pid = meta.get("pid")
            alive = False
            if pid:
                try:
                    os.kill(int(pid), 0)
                    alive = True
                except Exception:  # noqa: BLE001
                    alive = False
            if not alive:
                state = "lost"
        return {
            "exists": True,
            "state": state,
            "code": code,
            "meta": meta,
            "log": log_p,
        }

    def _format_result(self, result: dict) -> str:
        limit = 4000
        try:
            limit = max(200, int(self.config.get("max_output_chars") or 4000))
        except Exception:  # noqa: BLE001
            pass
        out = result["out"] or ""
        err = result["err"] or ""
        if len(out) + len(err) <= limit:
            raw = (out + err).strip("\n")
            return raw if raw else f"没有输出（退出码 {result['code']}）"
        out = out[-limit:]
        err = err[-limit:]
        parts = [f"退出码 {result['code']}"]
        if out:
            parts.append("stdout:\n" + out)
        if err:
            parts.append("stderr:\n" + err)
        return "\n".join(parts)

    def _audit_keep(self, default: int = 500) -> int:
        try:
            keep = int(self.config.get("audit_keep") or default)
        except (TypeError, ValueError):
            keep = default
        return max(100, keep)

    def _trim_audit(self) -> None:
        """审计只留最近 audit_keep 条，超了整文件重写（几百 KB 的事）。"""
        keep = self._audit_keep()
        try:
            if not AUDIT.exists():
                return
            lines = AUDIT.read_text(encoding="utf-8", errors="replace").splitlines()
            if len(lines) <= keep:
                return
            tmp = AUDIT.with_suffix(".tmp")
            tmp.write_text("\n".join(lines[-keep:]) + "\n", encoding="utf-8")
            tmp.replace(AUDIT)
            logger.info(f"[sudo_gate] 审计超过 {keep} 条，已只留最近 {keep} 条")
        except OSError as e:
            logger.warning(f"[sudo_gate] 审计裁剪失败：{e}")

    def _audit(self, record: dict) -> None:
        try:
            line = json.dumps({"ts": _now(), **record}, ensure_ascii=False)
            with AUDIT.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            self._trim_audit()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] 审计写入失败：{e}")

    # ---------------- 工具 ----------------

    @filter.llm_tool(name="sudo_request")
    async def tool_sudo_request(
        self, event: AstrMessageEvent, command: str, reason: str = "", background: bool = False
    ) -> str:
        """第一步：把要 root 执行的命令送去独立审核，再发按钮给管理员批。只回审批结论，不执行命令。

        审核没放行的命令不会等审批，直接拒。
        拿到「已同意」和票据之后，必须再用 sudo_run 把票据递进去，才会真正执行。
        命令要跑得久（apt、编译、备份）就把 background 设 True：批准后直接后台拉起，
        用 sudo_job 查进度，不会被框架 120 秒工具超时掐掉。

        Args:
            command(string): 要执行的完整 shell 命令，原样执行，不要带 sudo 前缀
            reason(string): 为什么要跑，一句话交代清楚
            background(boolean): 是否后台执行，默认 false；长命令用 true
        """
        command = (command or "").strip()
        if not command:
            return "命令为空，没有执行"
        if not self._password():
            return "插件里没有 sudo 密码，先到插件设置里填一次，再让我跑"
        admins = self._admin_ids()
        approver = (self.config.get("approver_umo") or "").strip()
        if not admins:
            # fail-closed：审批权来自 admins_id，没配管理员时后续审批必然过不了，
            # 发起端也直接拒绝，避免出现"谁都能发、谁都能批"的敞口
            return "AstrBot 里没有配置 admins_id，没有人有审批权，sudo 请求不受理。先在框架配置里把管理员 QQ 号填进 admins_id"
        if not approver and str(event.get_sender_id()) not in admins:
            return "这个会话没有审批人，管理员也不在场，sudo 请求没法批。让管理员本人发起，或者在插件设置里配好 approver_umo"
        rid = uuid.uuid4().hex
        review = await self._review(command, reason, event)
        logger.info(
            f"[sudo_gate] {rid[:8]} 审核 {review['verdict']}/{review['risk']}：{command[:80]}"
        )
        if review["verdict"] != "allow":
            self._audit(
                {"rid": rid, "command": command, "decision": "review_denied", "review": review}
            )
            logger.info(f"[sudo_gate] {rid[:8]} 审核拦下，不发审批卡片")
            return (
                f"审批结论：审核没放行，命令没有执行。风险{review['risk']}，"
                f"理由：{'；'.join(review['reasons']) or '无'}"
            )
        decision = await self._request(event, rid, command, review)
        if decision == "approve":
            self._audit(
                {
                    "rid": rid,
                    "command": command,
                    "decision": "approved_by_admin",
                    "review": review,
                }
            )
            if background:
                job = self._launch_job(rid, command)
                if not job["ok"]:
                    return f"审批通过了，但后台启动失败：{job['err']}"
                _ticket_set(rid, used=True, used_at=time.time())
                self._audit(
                    {
                        "rid": rid,
                        "command": command,
                        "decision": "job_started",
                        "review": review,
                        "pid": job.get("pid"),
                    }
                )
                logger.info(f"[sudo_gate] {rid[:8]} 已转后台，pid={job.get('pid')}")
                return (
                    f"审批结论：已同意，命令已转到后台跑。\n"
                    f"job：{rid}\n"
                    f"日志：{job['log']}\n"
                    f"用 sudo_job 传这张 job 号看进度和退出码，框架的工具超时碰不到它。"
                )
            return (
                f"审批结论：已同意。命令：{command}\n"
                f"票据：{rid}\n"
                f"下一步用 sudo_run 把这张票据递进去执行；票据 {int(TICKET_TTL)} 秒内有效，只能用一次。"
            )
        if decision == "deny":
            # 拒绝的审计由按钮回调 / 「不准」命令那条路写，这里不再重复记一条
            return "审批结论：已拒绝（管理员点了取消或发了不准），命令没有执行。"
        self._audit({"rid": rid, "command": command, "decision": "timeout", "review": review})
        return f"审批结论：等了 {self._ttl()} 秒没人批，作废，命令没有执行。"

    @filter.llm_tool(name="sudo_run")
    async def tool_sudo_run(self, event: AstrMessageEvent, ticket: str) -> str:
        """第二步：凭上一步批下来的票据执行命令，返回原始退出码和 stdout/stderr，原样回传不加工。

        票据绑定那条命令，单次有效，默认 60 秒作废。

        Args:
            ticket(string): sudo_request 返回的票据编号，可以只给前 8 位
        """
        rid, rec, hits = _ticket_resolve(ticket)
        if hits > 1:
            return f"有 {hits} 张票据都以这几位开头，再多给几位编号"
        if not rec:
            return "票据不存在，或者已经过期作废了"
        if rec.get("status") != "approve":
            return f"这张票据当前状态是 {rec.get('status')}，不是已同意，不能执行"
        if rec.get("used"):
            return "这张票据已经用过了，不能重复执行"
        decided = float(rec.get("decided_at") or 0)
        if decided and time.time() - decided > TICKET_TTL:
            _ticket_set(rid, status="expired")
            return f"票据超过 {int(TICKET_TTL)} 秒可用时限，作废，命令没有执行"
        _ticket_set(rid, used=True, used_at=time.time())
        command = rec["command"]
        review = rec.get("review") or {}
        result = await asyncio.to_thread(self._run, command)
        self._audit(
            {
                "rid": rid,
                "command": command,
                "decision": "executed",
                "review": review,
                "code": result["code"],
                "ok": result["ok"],
            }
        )
        logger.info(f"[sudo_gate] {rid[:8]} 执行完，退出码 {result['code']}")
        return self._format_result(result)

    @filter.llm_tool(name="sudo_job")
    async def tool_sudo_job(
        self, event: AstrMessageEvent, job_id: str, tail_lines: int = 40
    ) -> str:
        """查后台任务：跑完没有、退出码多少、日志尾部发生了什么。

        只查不执行，不需要审批。

        Args:
            job_id(string): sudo_request(background=True) 返回的 job 号
            tail_lines(number): 日志尾部显示多少行，默认 40
        """
        rid = (job_id or "").strip()
        if not rid or any(c not in "0123456789abcdefABCDEF" for c in rid):
            return "job 号格式不对，只由十六进制字符组成"
        st = self._job_status(rid)
        if not st.get("exists"):
            return "没有这个 job 号的记录"
        meta = st["meta"]
        try:
            n = max(1, min(200, int(tail_lines)))
        except Exception:  # noqa: BLE001
            n = 40
        state_cn = {"done": "已结束", "running": "还在跑", "lost": "进程没了但没留下退出码（可能被中断）"}
        head = f"job {rid[:8]} · {state_cn.get(st['state'], st['state'])}"
        if st["state"] == "done":
            head += f" · 退出码 {st['code']}"
        head += f"\n命令：{str(meta.get('command'))[:120]}"
        log_p = st["log"]
        tail = ""
        if log_p.exists():
            try:
                lines = log_p.read_text(encoding="utf-8", errors="replace").splitlines()
                tail = "\n".join(lines[-n:])
            except Exception as e:  # noqa: BLE001
                tail = f"（日志读不出来：{e}）"
        body = f"\n日志尾部 {n} 行：\n{tail}" if tail else "\n日志还是空的"
        return head + body

    @filter.llm_tool(name="sudo_audit")
    async def tool_sudo_audit(self, event: AstrMessageEvent, limit: int = 10) -> str:
        """看最近的 sudo 审批记录：谁发起的、命令、审核结论、批没批、退出码。

        Args:
            limit(number): 返回最近几条，默认 10
        """
        if not AUDIT.exists():
            return "还没有记录"
        try:
            n = max(1, min(50, int(limit)))
        except Exception:  # noqa: BLE001
            n = 10
        lines = AUDIT.read_text(encoding="utf-8").strip().splitlines()[-n:]
        out = []
        for line in lines:
            try:
                d = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            rv = d.get("review") or {}
            out.append(
                f"{d.get('ts')} {str(d.get('rid'))[:8]} {d.get('decision')} "
                f"[{rv.get('risk', '-')}] {str(d.get('command'))[:60]}"
            )
        return "\n".join(out) or "没有可读记录"

    # ---------------- 按钮点击 ----------------

    @staticmethod
    def _as_payload(value) -> dict:
        """把按钮载荷规整成 dict：可能是 dict，也可能是 JSON 字符串。"""
        if isinstance(value, dict):
            return value
        if isinstance(value, str):
            text = value.strip()
            if text.startswith("{"):
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:  # noqa: BLE001
                    return {}
        return {}

    def _decode_click(self, interaction) -> tuple[str, dict]:
        """从按钮交互里取出 action_id 和载荷，解码失败退回原始 action_id。"""
        raw_id = str(getattr(interaction, "action_id", "") or "")
        try:
            aid, data = decode_button_callback(interaction.callback_data)
            if aid:
                return aid, self._as_payload(data)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[sudo_gate] 按钮回调解码失败：{e}")
        return raw_id, self._as_payload(getattr(interaction, "data", None))

    def _pick_pending(self, rid_arg: str) -> tuple[str, dict] | None:
        TICKETS.mkdir(parents=True, exist_ok=True)
        cands: list[tuple[str, dict]] = []
        for path in TICKETS.glob("*.json"):
            rec = _ticket_read(path.stem)
            if not rec or rec.get("status") not in ("pending", "pending2"):
                continue
            if rid_arg and not path.stem.startswith(rid_arg):
                continue
            cands.append((path.stem, rec))
        cands.sort(key=lambda x: float(x[1].get("created") or 0), reverse=True)
        if not cands:
            return None
        if len(cands) > 1 and not rid_arg:
            return None
        return cands[0]

    async def _check_admin(self, event: AstrMessageEvent, rid: str, item: dict) -> bool:
        admins = self._admin_ids()
        if not admins:
            # fail-closed：没配管理员就没人有审批权，不能因为列表为空而放行所有人
            await event.send(MessageChain(chain=[Plain("尚未配置管理员（admins_id），没有人能审批这条请求")]))
            self._audit({"rid": rid, "command": item["command"], "decision": "no_admin_configured"})
            return False
        if str(event.get_sender_id()) not in admins:
            await event.send(MessageChain(chain=[Plain("只有管理员能批这条")]))
            self._audit({"rid": rid, "command": item["command"], "decision": "non_admin_click"})
            return False
        return True

    @filter.button_action()
    async def on_button(self, event: AstrMessageEvent):
        interaction = event.get_button_interaction()
        prefix, payload = self._decode_click(interaction)
        logger.info(
            f"[sudo_gate] 按钮点击 raw={getattr(interaction, 'action_id', '')!r} "
            f"aid={prefix!r} payload={str(payload)[:120]!r} "
            f"rid={str(payload.get('rid') or '')[:8]!r} sender={event.get_sender_id()}"
        )
        expected = (ACT_APPROVE, ACT_CONFIRM, ACT_OVERRIDE, ACT_CANCEL)
        act = None
        for name in sorted(expected, key=len, reverse=True):
            if prefix == name or prefix.startswith(f"{name}_"):
                act = name
                break
        if not act:
            logger.warning(f"[sudo_gate] 认不出这个按钮：{prefix!r}")
            return
        suffix = prefix[len(act):].lstrip("_").lower()
        found = _ticket_find(suffix)
        rid, item = found if found else ("", None)
        if not item or item.get("status") not in ("pending", "pending2"):
            await event.send(MessageChain(chain=[Plain("这条审批已经处理或过期了")]))
            event.stop_event()
            return
        if not await self._check_admin(event, rid, item):
            event.stop_event()
            return
        if act == ACT_OVERRIDE:
            _ticket_set(rid, status="pending2")
            await event.send(
                self._approval_chain(
                    rid, item["command"], item["review"], 2, item.get("who") or "助手"
                )
            )
            event.stop_event()
            return
        if act == ACT_APPROVE and item.get("status") == "pending2":
            await event.send(MessageChain(chain=[Plain("这条已经进入二次确认，请点二次确认那张卡片")]))
            event.stop_event()
            return
        _ticket_set(
            rid,
            status="approve" if act in (ACT_APPROVE, ACT_CONFIRM) else "deny",
            decided_at=time.time(),
        )
        if act == ACT_CANCEL:
            self._audit(
                {"rid": rid, "command": item["command"], "decision": "denied", "review": item["review"]}
            )
            await event.send(MessageChain(chain=[Plain(f"已拒绝，命令不会执行。编号 {rid[:8]}")]))
        else:
            await event.send(MessageChain(chain=[Plain(f"已同意。编号 {rid[:8]}")]))
        event.stop_event()

    @filter.command("准")
    async def cmd_approve(self, event: AstrMessageEvent, rid: str = ""):
        picked = self._pick_pending(rid.strip().lower())
        if not picked:
            await event.send(
                MessageChain(chain=[Plain("没有能对上的待审批请求，或者同时有好几条，把编号前几位带上")])
            )
            return
        rid_full, item = picked
        if not await self._check_admin(event, rid_full, item):
            return
        _ticket_set(rid_full, status="approve", decided_at=time.time())
        await event.send(MessageChain(chain=[Plain(f"已同意。编号 {rid_full[:8]}")]))

    @filter.command("不准")
    async def cmd_deny(self, event: AstrMessageEvent, rid: str = ""):
        picked = self._pick_pending(rid.strip().lower())
        if not picked:
            await event.send(
                MessageChain(chain=[Plain("没有能对上的待审批请求，或者同时有好几条，把编号前几位带上")])
            )
            return
        rid_full, item = picked
        if not await self._check_admin(event, rid_full, item):
            return
        _ticket_set(rid_full, status="deny", decided_at=time.time())
        self._audit(
            {
                "rid": rid_full,
                "command": item.get("command"),
                "decision": "denied",
                "review": item.get("review"),
            }
        )
        await event.send(MessageChain(chain=[Plain(f"已拒绝，命令不会执行。编号 {rid_full[:8]}")]))

    async def terminate(self):
        logger.info("[sudo_gate] 插件卸载，票据留在 data/tickets 里，下次加载还能接着用")
