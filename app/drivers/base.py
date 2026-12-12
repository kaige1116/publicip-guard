"""驱动层公共契约。

对齐 accors/dsh-home-router 的做法：每种固件一个 DriverDefinition，
把「怎么探测」「怎么建实例」「有哪些能力」都挂在定义上，注册表只做查表，
调用方（main.py）永远只面对 get_status / redial / restart 三个能力。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

log = logging.getLogger("publicip-guard.drivers")

# paramiko 连接失败时会往 stderr 打完整 traceback，这里静音，错误由调用方统一转述
logging.getLogger("paramiko").setLevel(logging.CRITICAL)


class AdapterError(RuntimeError):
    """适配器操作失败，消息直接展示给用户。"""


# 探针：给一个主机端口，返回该固件指纹接口的原始结果（只读，不登录）
Probe = Callable[[str, int], Awaitable[dict]]

# 解释器：把探针结果翻译成 (是否命中, 置信度, 给人看的依据)
Interpreter = Callable[[dict], "tuple[bool, int, str]"]

# 工厂：拿配置字典造一个驱动实例
Factory = Callable[[dict], Any]


@dataclass(frozen=True)
class DriverDefinition:
    """一种接入方式的完整描述。

    capabilities 决定这个驱动支持哪些动作，调用方据此判断能力而不是靠 if/else；
    probe/interpret 只做只读探测，绝不登录，避免把用户账号探到锁定。
    """

    id: str
    label: str
    capabilities: tuple[str, ...]
    iface_default: str
    username_default: str
    password_note: str
    title_hints: tuple[str, ...]
    title_score: int
    probe: Probe
    interpret: Interpreter
    create: Factory

    def supports(self, action: str) -> bool:
        return action in self.capabilities

    def suggest(self) -> dict:
        """新建配置时给前端的默认值提示。"""
        return {
            "iface": self.iface_default,
            "username": self.username_default,
            "password_note": self.password_note,
        }

    def as_dict(self) -> dict:
        """给 API / 页面用的可序列化描述。"""
        return {
            "id": self.id,
            "label": self.label,
            "capabilities": list(self.capabilities),
            "suggest": self.suggest(),
        }
