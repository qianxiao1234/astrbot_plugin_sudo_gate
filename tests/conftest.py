"""pytest 配置：在导入 main.py 前注入最小的 fake astrbot 模块。

本仓库依赖 AstrBot 运行时，但管理员审批校验（_check_admin）与
sudo_request 发起闸门可以在不启动 AstrBot 的情况下独立测试。
这里用轻量桩模块替身模拟 main.py 实际用到的 astrbot 接口。
"""

import importlib.util
import logging
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # 插件根目录（main.py 所在）


def _identity_decorator_factory(*_args, **_kwargs):
    """支持 register(...)、filter.command("准")、filter.llm_tool(name=...)、filter.button_action() 等调用形式。"""

    def decorator(fn):
        return fn

    return decorator


def _install_fake_astrbot():
    if "astrbot" in sys.modules:
        return

    astrbot = types.ModuleType("astrbot")
    api = types.ModuleType("astrbot.api")
    event = types.ModuleType("astrbot.api.event")
    star = types.ModuleType("astrbot.api.star")
    components = types.ModuleType("astrbot.api.message_components")
    core = types.ModuleType("astrbot.core")
    msg_result = types.ModuleType("astrbot.core.message.message_event_result")
    button_interaction = types.ModuleType("astrbot.core.platform.button_interaction")

    class _Filter:
        command = staticmethod(_identity_decorator_factory)
        llm_tool = staticmethod(_identity_decorator_factory)
        button_action = staticmethod(_identity_decorator_factory)

    class MessageChain:
        def __init__(self, chain=None):
            self.chain = chain or []

    class Plain:
        def __init__(self, text=""):
            self.text = text

    class Button:
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

    class ActionRow:
        def __init__(self, *components):
            self.components = components

    class Star:
        def __init__(self, context=None):
            self.context = context

    api.logger = logging.getLogger("sudo_gate_test")
    event.filter = _Filter
    event.AstrMessageEvent = type("AstrMessageEvent", (), {})
    star.Context = type("Context", (), {})
    star.Star = Star
    star.register = staticmethod(_identity_decorator_factory)
    components.Plain = Plain
    components.Button = Button
    components.ActionRow = ActionRow
    msg_result.MessageChain = MessageChain
    button_interaction.decode_button_callback = staticmethod(_identity_decorator_factory)
    button_interaction.encode_button_callback = staticmethod(_identity_decorator_factory)

    api.event = event
    api.star = star
    api.message_components = components
    astrbot.api = api
    astrbot.core = core
    core.message = types.ModuleType("astrbot.core.message")
    core.message.message_event_result = msg_result
    core.platform = types.ModuleType("astrbot.core.platform")
    core.platform.button_interaction = button_interaction

    sys.modules["astrbot"] = astrbot
    sys.modules["astrbot.api"] = api
    sys.modules["astrbot.api.event"] = event
    sys.modules["astrbot.api.star"] = star
    sys.modules["astrbot.api.message_components"] = components
    sys.modules["astrbot.core"] = core
    sys.modules["astrbot.core.message"] = core.message
    sys.modules["astrbot.core.message.message_event_result"] = msg_result
    sys.modules["astrbot.core.platform"] = core.platform
    sys.modules["astrbot.core.platform.button_interaction"] = button_interaction


_install_fake_astrbot()


def load_plugin_module():
    """显式加载插件 main.py，避免与其它名为 main 的模块冲突。"""
    name = "astrbot_plugin_sudo_gate_main"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "main.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


plugin_module = load_plugin_module()
