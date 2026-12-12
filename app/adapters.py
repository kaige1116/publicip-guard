"""兼容层。

真正的实现已经搬到 app/drivers/（每个固件一个驱动 + 一个注册表）。
这里只保留旧的导入名，main.py 和 tests 不用跟着改：

    AdapterError / ZteAdapter / UbusAdapter / detect_router / get_adapter

新代码建议直接用 `from drivers import get_driver, list_drivers`。
"""

from __future__ import annotations

from drivers import AdapterError, DRIVERS, get_driver, list_drivers
from drivers.detect import detect_router
from drivers.openwrt import UbusAdapter
from drivers.zte import ZteAdapter

# 老名字：get_adapter 就是注册表查表
get_adapter = get_driver

__all__ = [
    "AdapterError",
    "DRIVERS",
    "UbusAdapter",
    "ZteAdapter",
    "detect_router",
    "get_adapter",
    "list_drivers",
]
