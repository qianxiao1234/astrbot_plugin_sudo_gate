"""pytest 配置：在导入 main.py 前注入最小的 fake astrbot 模块。

本插件依赖 AstrBot 运行时，但审批的管理员校验逻辑可以在不启动
AstrBot 的情况下独立测试。这里用轻量桩模块替身模拟 main.py 实际
导入的 astrbot 接口（register/filter/Star/MessageChain 等）。
"""

import importlib.util
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _identity_decorator_factory(*_args, **_kwargs):
    """支持 register(...)、filter.command(...)、llm_tool(name=...)、button_action() 的调用形式。"""
    def decorator(fn):
        return fn

    return decorator


class FakeMessageChain:
    def __init__(self, chain=None):
        self.chain = chain or []


def _install_fake_astrbot():
    if "astrbot" in sys.modules:
        return

    astrbot = types.ModuleType("astrbot")
    api = types.ModuleType("astrbot.api")
    event = types.ModuleType("astrbot.api.event")
    star = types.ModuleType("astrbot.api.star")
    components = types.ModuleType("astrbot.api.message_components")
    core_message = types.ModuleType("astrbot.core.message.message_event_result")
    core_platform = types.ModuleType("astrbot.core.platform.button_interaction")

    class _Filter:
        command = staticmethod(_identity_decorator_factory)
        llm_tool = staticmethod(_identity_decorator_factory)
        button_action = staticmethod(_identity_decorator_factory)

    class Star:
        def __init__(self, context=None):
            self.context = context

    event.filter = _Filter
    event.AstrMessageEvent = type("AstrMessageEvent", (), {})
    event.MessageEventResult = type("MessageEventResult", (), {})
    star.Context = type("Context", (), {})
    star.Star = Star
    star.register = staticmethod(_identity_decorator_factory)
    components.Plain = type("Plain", (), {"__init__": lambda self, text="": setattr(self, "text", text)})
    components.Button = type("Button", (), {})
    components.ActionRow = type("ActionRow", (), {})
    core_message.MessageChain = FakeMessageChain
    core_platform.decode_button_callback = lambda *a, **k: None
    core_platform.encode_button_callback = lambda *a, **k: ""

    api.event = event
    api.star = star
    api.message_components = components
    api.logger = type("Logger", (), {"info": staticmethod(print), "warning": staticmethod(print), "error": staticmethod(print), "debug": staticmethod(lambda *a, **k: None)})()
    astrbot.api = api
    astrbot.core = types.ModuleType("astrbot.core")
    astrbot.core.message = types.ModuleType("astrbot.core.message")
    astrbot.core.message.message_event_result = core_message
    astrbot.core.platform = types.ModuleType("astrbot.core.platform")
    astrbot.core.platform.button_interaction = core_platform

    for name, mod in {
        "astrbot": astrbot,
        "astrbot.api": api,
        "astrbot.api.event": event,
        "astrbot.api.star": star,
        "astrbot.api.message_components": components,
        "astrbot.core": astrbot.core,
        "astrbot.core.message": astrbot.core.message,
        "astrbot.core.message.message_event_result": core_message,
        "astrbot.core.platform": astrbot.core.platform,
        "astrbot.core.platform.button_interaction": core_platform,
    }.items():
        sys.modules[name] = mod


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
