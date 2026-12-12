"""驱动注册表。

加一种固件 = 新建 app/drivers/<名字>.py 写一个 DriverDefinition，然后加进 _ALL。
调用方永远只面对 get_status / redial / restart 三个能力，不写品牌 if/else。
"""

from __future__ import annotations

from .base import AdapterError, DriverDefinition
from .openwrt import UBUS, UbusAdapter
from .zte import ZTE, ZteAdapter

_ALL: tuple[DriverDefinition, ...] = (ZTE, UBUS)

DRIVERS: dict[str, DriverDefinition] = {d.id: d for d in _ALL}


def list_drivers() -> list[dict]:
    """给 API / 页面用的驱动清单。"""
    return [d.as_dict() for d in _ALL]


def get_driver(cfg: dict):
    """按 cfg["type"] 造驱动实例；不填默认 zte（兼容老配置）。"""
    kind = (cfg.get("type") or "zte").lower()
    definition = DRIVERS.get(kind)
    if definition is None:
        raise AdapterError(f"未知的接入方式：{kind}（只支持 {' / '.join(DRIVERS)}）")
    return definition.create(cfg)


__all__ = [
    "AdapterError",
    "DRIVERS",
    "DriverDefinition",
    "UbusAdapter",
    "ZteAdapter",
    "get_driver",
    "list_drivers",
]
