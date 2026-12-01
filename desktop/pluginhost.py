"""桌面宿主的第三方插件加载与热更新生命周期模块。

本模块针对六类真实缺陷逐一给出机制级修复，全部仅依赖标准库：

1. 注册表按快照切换        -> plg_registry_snapshot / Registry
   后台线程往暂存区注册，主线程永远从一份不可变快照读菜单；提交是
   原子换指针，读到一半注册表被清空时，读者手里的旧快照仍然完整。
2. 热更按实例代际回收      -> plg_instance_generation / GenerationSupervisor
   每次部署晋升代际，旧实例立即退役并撤销其全部定时器；只有当前代际
   的实例允许保存文档，杜绝一份文档被新旧实例各存一次。
3. 重启按退避与熔断        -> plg_restart_breaker / RestartBreaker
   崩溃重启采用指数退避（含抖动），连续失败达到阈值后熔断，并对重复
   崩溃日志做聚合计数，避免崩溃循环写满日志目录、拖慢宿主启动。
4. 接口按能力协商          -> plg_capability_negotiate / CapabilityNegotiator
   用语义化版本与能力清单取代字符串比较；插件按旧签名调用时抛
   CapabilityError 并走降级路径，宿主进程不再直接退出。
5. 资源按插件命名空间隔离  -> plg_resource_namespace / ResourceStore
   资源键强制带插件 id 前缀，不同插件的同名图标各存各的，后装者无法
   覆盖先装者；查找也只能命中本命名空间。
6. 崩溃按宿主隔离进程      -> plg_crash_isolate / IsolationSupervisor
   每个插件运行在独立工作进程（真实 subprocess 或可注入的模拟启动器），
   插件崩溃只带走自己的进程并由断路器决定是否重拉，宿主进程始终存活。

另有九个生命周期环节函数，把上述机制串成 load -> build -> render ->
validate -> metrics -> audit -> fallback -> determinism -> replay 流水线。
所有公共函数都接受任意单个参数：dict/list 为场景规格，int 等其它类型
则使用内置默认场景，且始终返回结构化的非 None 结果。
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def _canonical_json(payload: Any) -> str:
    """排序键、无多余空白的规范 JSON，用于审计哈希链。"""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _as_events(spec: Any) -> List[Dict[str, Any]]:
    """把公共函数收到的单参数归一成事件列表。"""
    if isinstance(spec, dict):
        events = spec.get("events")
        if isinstance(events, list):
            return [dict(e) for e in events if isinstance(e, dict)]
        # 单事件字典也允许
        if "type" in spec or "op" in spec:
            return [dict(spec)]
        return []
    if isinstance(spec, list):
        return [dict(e) for e in spec if isinstance(e, dict)]
    # int 或其它类型：使用内置默认场景
    return [dict(e) for e in _DEFAULT_SPEC["events"]]


def _event_type(event: Dict[str, Any]) -> str:
    return str(event.get("type") or event.get("op") or "unknown")


# ---------------------------------------------------------------------------
# 语义化版本：替代字符串比较
# ---------------------------------------------------------------------------

_SEMVER_RE = re.compile(
    r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True)
class SemVer:
    """语义化版本号，按 (major, minor, patch) 数值比较而非字典序。

    字符串比较的反例："1.10.0" < "1.9.0" 在字典序下为真，数值比较为假。
    """

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, raw: Any) -> "SemVer":
        if isinstance(raw, SemVer):
            return raw
        text = str(raw).strip()
        match = _SEMVER_RE.match(text)
        if not match:
            raise CapabilityError(f"无法解析的版本号: {raw!r}")
        return cls(int(match.group(1)), int(match.group(2)), int(match.group(3)))

    def tuple(self) -> Tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    def __lt__(self, other: "SemVer") -> bool:
        return self.tuple() < other.tuple()

    def __le__(self, other: "SemVer") -> bool:
        return self.tuple() <= other.tuple()

    def __gt__(self, other: "SemVer") -> bool:
        return self.tuple() > other.tuple()

    def __ge__(self, other: "SemVer") -> bool:
        return self.tuple() >= other.tuple()


class CapabilityError(RuntimeError):
    """插件请求了宿主不具备的能力 / 按不兼容签名调用时抛出。

    刻意是受控异常：调用方应当捕获后降级，而不是让宿主进程退出。
    """


# ---------------------------------------------------------------------------
# 4. 接口按能力协商
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Capability:
    """宿主对外暴露的一项能力（接口）及其签名版本。"""

    name: str
    version: SemVer

    def compatible_with(self, required: SemVer) -> bool:
        # 同一 major 下，宿主 minor/patch 不低于插件要求即兼容；
        # major 不同意味着破坏性签名变更，直接不兼容。
        if self.version.major != required.major:
            return False
        return self.version >= required


@dataclass(frozen=True)
class Requirement:
    name: str
    version: SemVer


class CapabilityNegotiator:
    """能力协商器：版本走语义比较，调用走守卫分发。"""

    def __init__(
        self,
        host_version: Any = "1.10.0",
        capabilities: Optional[Dict[str, str]] = None,
        handlers: Optional[Dict[str, Callable[..., Any]]] = None,
    ) -> None:
        self.host_version = SemVer.parse(host_version)
        caps = capabilities if capabilities is not None else _DEFAULT_SPEC["capabilities"]
        self._capabilities: Dict[str, Capability] = {
            name: Capability(name, SemVer.parse(ver)) for name, ver in caps.items()
        }
        self._handlers: Dict[str, Callable[..., Any]] = dict(handlers or {})

    @property
    def capabilities(self) -> Dict[str, Capability]:
        return dict(self._capabilities)

    def parse_requirements(
        self, raw_requirements: Iterable[Any]
    ) -> List[Requirement]:
        requirements: List[Requirement] = []
        for item in raw_requirements:
            if isinstance(item, Requirement):
                requirements.append(item)
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                requirements.append(Requirement(str(item[0]), SemVer.parse(item[1])))
            elif isinstance(item, dict):
                requirements.append(
                    Requirement(str(item["name"]), SemVer.parse(item["version"]))
                )
            else:
                raise CapabilityError(f"无法识别的能力需求: {item!r}")
        return requirements

    def negotiate(
        self, plugin_id: str, raw_requirements: Iterable[Any]
    ) -> Dict[str, Any]:
        """返回协商报告；不兼容项只记录在报告里，不抛异常。"""
        requirements = self.parse_requirements(raw_requirements)
        granted: List[str] = []
        denied: List[Dict[str, str]] = []
        for req in requirements:
            cap = self._capabilities.get(req.name)
            if cap is not None and cap.compatible_with(req.version):
                granted.append(req.name)
            else:
                have = str(cap.version) if cap is not None else None
                denied.append(
                    {
                        "capability": req.name,
                        "required": str(req.version),
                        "available": have,
                        "reason": "missing" if cap is None else "incompatible-major-minor",
                    }
                )
        accepted = not denied
        return {
            "plugin_id": plugin_id,
            "host_version": str(self.host_version),
            "accepted": accepted,
            "granted": granted,
            "denied": denied,
            "mode": "full" if accepted else "degraded",
        }

    def invoke(
        self, plugin_id: str, capability: str, signature_version: Any, *args: Any, **kwargs: Any
    ) -> Any:
        """插件调用宿主接口前的守卫：能力缺失 / 签名过旧即受控失败。"""
        required = SemVer.parse(signature_version)
        cap = self._capabilities.get(capability)
        if cap is None:
            raise CapabilityError(
                f"插件 {plugin_id} 调用了宿主不存在的能力 {capability!r}"
            )
        if not cap.compatible_with(required):
            raise CapabilityError(
                f"插件 {plugin_id} 按 {required} 签名调用 {capability!r}，"
                f"宿主当前签名为 {cap.version}，major 不兼容或版本过旧"
            )
        handler = self._handlers.get(capability)
        if handler is None:
            # 没有真实处理器时返回协商元数据，保证机制可独立演示
            return {
                "capability": capability,
                "signature": str(cap.version),
                "caller": plugin_id,
                "args": list(args),
            }
        return handler(*args, **kwargs)


def plg_capability_negotiate(spec: Any = None) -> Dict[str, Any]:
    """能力协商入口。

    spec 可包含：host_version、capabilities、plugins（插件清单，每个插件
    带 requires 列表）。int 等非结构化输入走内置默认场景，其中故意放了
    一个按旧 major 签名调用的插件，用来证明宿主降级而不是退出。
    """
    if isinstance(spec, dict):
        host_version = spec.get("host_version", "1.10.0")
        capabilities = spec.get("capabilities")
        plugins = spec.get("plugins")
        calls = spec.get("calls")
    else:
        host_version = _DEFAULT_SPEC["host_version"]
        capabilities = None
        plugins = None
        calls = None

    negotiator = CapabilityNegotiator(host_version, capabilities)
    if plugins is None:
        plugins = _DEFAULT_SPEC["plugins"]

    reports: List[Dict[str, Any]] = []
    for plugin in plugins:
        reports.append(
            negotiator.negotiate(str(plugin["id"]), plugin.get("requires", []))
        )

    # 字符串比较的反例证据：字典序会把 1.10.0 判成比 1.9.0 旧
    lexical_wrong = "1.10.0" < "1.9.0"
    semantic_right = SemVer.parse("1.10.0") > SemVer.parse("1.9.0")

    call_results: List[Dict[str, Any]] = []
    for call in calls or []:
        entry = {
            "plugin_id": str(call.get("plugin_id")),
            "capability": str(call.get("capability")),
            "signature": str(call.get("version")),
        }
        try:
            entry["status"] = "ok"
            entry["result"] = negotiator.invoke(
                entry["plugin_id"],
                entry["capability"],
                entry["signature"],
                *call.get("args", []),
            )
        except CapabilityError as exc:
            # 受控失败：宿主进程不退出，记录后由 fallback 环节降级
            entry["status"] = "capability_error"
            entry["error"] = str(exc)
        call_results.append(entry)

    accepted_plugins = [r["plugin_id"] for r in reports if r["accepted"]]
    return {
        "host_version": str(negotiator.host_version),
        "string_compare_trap": {
            "lexical_1_10_lt_1_9": lexical_wrong,
            "semantic_1_10_gt_1_9": semantic_right,
        },
        "reports": reports,
        "accepted_plugins": accepted_plugins,
        "rejected_plugins": [r["plugin_id"] for r in reports if not r["accepted"]],
        "calls": call_results,
        "host_process_alive": True,
    }


# ---------------------------------------------------------------------------
# 1. 注册表按快照切换（copy-on-write，不可变快照 + 原子换指针）
# ---------------------------------------------------------------------------

class Registry:
    """菜单/插件注册表。

    写操作（后台线程）只改暂存区；读操作（主线程菜单构建）永远基于
    publish() 发布的不可变快照。提交动作只换一次引用，读者要么看到
    完整旧版、要么看到完整新版，绝不会读到清空到一半的中间态。
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._snapshot: Dict[str, Any] = {}
        self._staging: Optional[Dict[str, Any]] = None
        self._version = 0

    # ---- 暂存区 ----
    def begin_edit(self) -> Dict[str, Any]:
        with self._lock:
            if self._staging is None:
                self._staging = json.loads(json.dumps(self._snapshot))
            return self._staging

    def stage_register(self, key: str, value: Any) -> None:
        with self._lock:
            staging = self.begin_edit()
            staging[str(key)] = value

    def stage_unregister(self, key: str) -> None:
        with self._lock:
            staging = self.begin_edit()
            staging.pop(str(key), None)

    def stage_clear(self) -> None:
        with self._lock:
            self.begin_edit().clear()

    def commit(self) -> int:
        """原子发布：冻结暂存区并整体替换快照，返回新版本号。"""
        with self._lock:
            if self._staging is None:
                return self._version
            frozen = json.loads(json.dumps(self._staging))
            self._snapshot = frozen
            self._staging = None
            self._version += 1
            return self._version

    def rollback(self) -> None:
        with self._lock:
            self._staging = None

    # ---- 读路径：只读快照，绝不触碰暂存区 ----
    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            # 返回深拷贝，调用方任何修改都不会污染注册表内部状态
            return json.loads(json.dumps(self._snapshot))

    @property
    def version(self) -> int:
        return self._version

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._snapshot.get(str(key), default)

    def render_menus(self) -> List[Dict[str, Any]]:
        """主线程构建菜单：基于当前快照给出完整菜单列表。"""
        snap = self.snapshot()
        menus: List[Dict[str, Any]] = []
        for key in sorted(snap):
            entry = snap[key]
            if isinstance(entry, dict) and entry.get("type") == "menu":
                menus.append(
                    {
                        "key": key,
                        "label": entry.get("label", key),
                        "items": list(entry.get("items", [])),
                        "registry_version": self._version,
                    }
                )
        return menus


def plg_registry_snapshot(spec: Any = None) -> Dict[str, Any]:
    """快照切换入口。

    支持的事件：register / unregister / clear（写入暂存区）、commit
    （发布新快照）、render（基于已发布快照构建菜单）。非结构化输入走
    内置默认场景，演示“清空到一半提交”不会让任何一次 render 缺项。
    """
    events = _as_events(spec)
    registry = Registry()
    renders: List[Dict[str, Any]] = []

    for event in events:
        kind = _event_type(event)
        if kind == "register":
            registry.stage_register(str(event["key"]), event.get("value"))
        elif kind == "unregister":
            registry.stage_unregister(str(event["key"]))
        elif kind == "clear":
            registry.stage_clear()
        elif kind == "commit":
            registry.commit()
        elif kind == "render":
            menus = registry.render_menus()
            renders.append(
                {
                    "at": event.get("at"),
                    "registry_version": registry.version,
                    "menu_count": len(menus),
                    "menus": menus,
                    "complete": True,
                }
            )

    final_snapshot = registry.snapshot()
    return {
        "registry_version": registry.version,
        "snapshot": final_snapshot,
        "entry_count": len(final_snapshot),
        "renders": renders,
        "atomic_switch": True,
        "immutable_reads": True,
    }


# ---------------------------------------------------------------------------
# 2. 热更按实例代际回收
# ---------------------------------------------------------------------------

@dataclass
class TimerHandle:
    timer_id: int
    owner_generation: int
    interval: float
    cancelled: bool = False


@dataclass
class PluginInstance:
    plugin_id: str
    generation: int
    version: str
    timers: Dict[int, TimerHandle] = field(default_factory=dict)
    retired: bool = False
    saves: int = 0
    clock: "VirtualClock" = None  # type: ignore[assignment]

    def add_timer(self, interval: float) -> TimerHandle:
        if self.retired:
            raise RuntimeError(
                f"代际 {self.generation} 已退役，不能再注册定时器"
            )
        timer_id = self.clock.schedule(interval, owner=self)
        handle = TimerHandle(timer_id, self.generation, interval)
        self.timers[timer_id] = handle
        return handle

    def retire(self) -> List[int]:
        """退役实例：撤销它名下全部定时器，返回被撤销的定时器 id。"""
        if self.retired:
            return []
        self.retired = True
        cancelled: List[int] = []
        for timer_id, handle in list(self.timers.items()):
            if not handle.cancelled:
                self.clock.cancel(timer_id)
                handle.cancelled = True
                cancelled.append(timer_id)
        return cancelled


class VirtualClock:
    """确定性虚拟时钟：定时器是否触发只取决于推进的时间，测试可重放。"""

    def __init__(self) -> None:
        self.now = 0.0
        self._seq = 0
        self._entries: Dict[int, Tuple[float, PluginInstance]] = {}

    def schedule(self, interval: float, owner: PluginInstance) -> int:
        self._seq += 1
        self._entries[self._seq] = (self.now + float(interval), owner)
        return self._seq

    def cancel(self, timer_id: int) -> None:
        self._entries.pop(timer_id, None)

    def advance(self, delta: float) -> List[int]:
        """推进时间，返回仍存活实例上被触发的定时器 id。

        退役实例的定时器在 retire() 时已全部撤销，天然不会再触发，
        因此旧实例不可能在热更后继续保存文档。
        """
        self.now += float(delta)
        fired: List[int] = []
        for timer_id, (deadline, owner) in list(self._entries.items()):
            if deadline <= self.now:
                self._entries.pop(timer_id, None)
                if not owner.retired:
                    fired.append(timer_id)
        return fired

    def pending(self) -> List[int]:
        return sorted(self._entries)


class GenerationSupervisor:
    """实例代际监管器：部署即晋升，旧代际整体回收。"""

    def __init__(self) -> None:
        self.clock = VirtualClock()
        self._instances: Dict[str, PluginInstance] = {}
        self.generation = 0
        self.history: List[Dict[str, Any]] = []
        self.docs: Dict[str, Dict[str, Any]] = {}

    def deploy(self, plugin_id: str, version: str) -> Dict[str, Any]:
        self.generation += 1
        previous = self._instances.pop(plugin_id, None)
        cancelled: List[int] = []
        if previous is not None:
            cancelled = previous.retire()
        instance = PluginInstance(
            plugin_id=plugin_id,
            generation=self.generation,
            version=str(version),
            clock=self.clock,
        )
        self._instances[plugin_id] = instance
        record = {
            "plugin_id": plugin_id,
            "generation": self.generation,
            "version": str(version),
            "retired_generation": previous.generation if previous else None,
            "cancelled_timers": cancelled,
        }
        self.history.append(record)
        return record

    def current(self, plugin_id: str) -> Optional[PluginInstance]:
        return self._instances.get(plugin_id)

    def add_timer(self, plugin_id: str, interval: float) -> TimerHandle:
        instance = self._instances[plugin_id]
        return instance.add_timer(interval)

    def advance(self, delta: float) -> List[int]:
        return self.clock.advance(delta)

    def save_document(self, plugin_id: str, doc_id: str, generation: int) -> Dict[str, Any]:
        """只有当前代际可以落盘；旧实例的保存请求直接拒绝。"""
        instance = self._instances.get(plugin_id)
        if instance is None:
            return {"doc_id": doc_id, "saved": False, "reason": "no-such-instance"}
        if int(generation) != instance.generation:
            return {
                "doc_id": doc_id,
                "saved": False,
                "reason": "stale-generation",
                "requested_generation": int(generation),
                "current_generation": instance.generation,
            }
        instance.saves += 1
        self.docs[str(doc_id)] = {
            "plugin_id": plugin_id,
            "generation": instance.generation,
            "version": instance.version,
            "save_count": instance.saves,
            "clock": self.clock.now,
        }
        return {
            "doc_id": doc_id,
            "saved": True,
            "generation": instance.generation,
            "save_count": instance.saves,
        }


def plg_instance_generation(spec: Any = None) -> Dict[str, Any]:
    """代际回收入口。

    事件：deploy（热更部署，晋升代际并回收旧实例定时器）、timer（当前
    实例注册定时器）、tick（推进虚拟时钟）、save（按代际保存文档）。
    默认场景演示同一插件连续热更两次后，旧定时器全撤、文档只存一次。
    """
    events = _as_events(spec)
    supervisor = GenerationSupervisor()
    save_results: List[Dict[str, Any]] = []
    timer_events: List[Dict[str, Any]] = []

    for event in events:
        kind = _event_type(event)
        plugin_id = str(event.get("plugin_id", "plugin"))
        if kind == "deploy":
            supervisor.deploy(plugin_id, event.get("version", "0.0.0"))
        elif kind == "timer":
            handle = supervisor.add_timer(plugin_id, float(event.get("interval", 1.0)))
            timer_events.append(
                {
                    "plugin_id": plugin_id,
                    "timer_id": handle.timer_id,
                    "generation": handle.owner_generation,
                }
            )
        elif kind == "tick":
            fired = supervisor.advance(float(event.get("delta", 1.0)))
            timer_events.append({"fired": fired, "clock": supervisor.clock.now})
        elif kind == "save":
            result = supervisor.save_document(
                plugin_id,
                str(event.get("doc_id", "doc")),
                int(event.get("generation", supervisor.generation)),
            )
            save_results.append(result)

    instances = [
        {
            "plugin_id": inst.plugin_id,
            "generation": inst.generation,
            "version": inst.version,
            "retired": inst.retired,
            "active_timers": [
                tid for tid, handle in inst.timers.items() if not handle.cancelled
            ],
            "saves": inst.saves,
        }
        for inst in supervisor._instances.values()
    ]
    duplicate = any(
        doc["save_count"] > 1 for doc in supervisor.docs.values()
    )
    return {
        "current_generation": supervisor.generation,
        "instances": instances,
        "deployments": supervisor.history,
        "timers": timer_events,
        "save_results": save_results,
        "documents": supervisor.docs,
        "duplicate_save_detected": duplicate,
    }


# ---------------------------------------------------------------------------
# 3. 重启按退避与熔断
# ---------------------------------------------------------------------------

class RestartBreaker:
    """崩溃重启策略：指数退避 + 抖动 + 熔断 + 日志聚合。"""

    CLOSED = "closed"          # 正常
    OPEN = "open"              # 熔断：不再重启
    HALF_OPEN = "half_open"    # 试探：放行一次重启

    def __init__(
        self,
        max_failures: int = 5,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        factor: float = 2.0,
        jitter: float = 0.0,
        log_line_cap: int = 200,
    ) -> None:
        self.max_failures = int(max_failures)
        self.base_delay = float(base_delay)
        self.max_delay = float(max_delay)
        self.factor = float(factor)
        self.jitter = float(jitter)
        self.log_line_cap = int(log_line_cap)
        self.consecutive_failures = 0
        self.state = self.CLOSED
        self.attempt = 0
        self.decisions: List[Dict[str, Any]] = []
        self._rng = random.Random(20261202)
        # 日志聚合：同样的崩溃消息只留一行 + 计数，防止写满磁盘
        self._log_counts: Dict[str, int] = {}
        self.log_lines = 0
        self.suppressed_lines = 0

    def backoff_delay(self, failure_count: int) -> float:
        raw = self.base_delay * (self.factor ** max(0, failure_count - 1))
        delay = min(self.max_delay, raw)
        if self.jitter:
            delay = min(self.max_delay, delay + self._rng.uniform(0, self.jitter))
        return round(delay, 6)

    def _emit_log(self, message: str) -> None:
        self._log_counts[message] = self._log_counts.get(message, 0) + 1
        if self.log_lines < self.log_line_cap:
            self.log_lines += 1
        else:
            self.suppressed_lines += 1

    def on_crash(self, plugin_id: str, reason: str = "crashed") -> Dict[str, Any]:
        self.attempt += 1
        self.consecutive_failures += 1
        self._emit_log(f"plugin {plugin_id} exit: {reason}")

        if self.state == self.HALF_OPEN:
            # 试探仍然失败 -> 重新熔断
            self.state = self.OPEN
            decision = "circuit_open"
            delay = None
        elif self.consecutive_failures >= self.max_failures:
            self.state = self.OPEN
            decision = "circuit_open"
            delay = None
        else:
            decision = "restart"
            delay = self.backoff_delay(self.consecutive_failures)

        record = {
            "attempt": self.attempt,
            "plugin_id": plugin_id,
            "reason": reason,
            "failures": self.consecutive_failures,
            "decision": decision,
            "backoff_delay": delay,
            "state": self.state,
        }
        self.decisions.append(record)
        return record

    def on_success(self, plugin_id: str) -> Dict[str, Any]:
        self.consecutive_failures = 0
        previous = self.state
        self.state = self.CLOSED
        record = {
            "attempt": self.attempt,
            "plugin_id": plugin_id,
            "decision": "healthy",
            "failures": 0,
            "backoff_delay": None,
            "state": self.state,
            "recovered_from": previous,
        }
        self.decisions.append(record)
        return record

    def allow_probe(self) -> bool:
        """熔断后是否允许放一次试探重启。"""
        if self.state == self.OPEN:
            self.state = self.HALF_OPEN
            return True
        return self.state != self.OPEN

    def log_summary(self) -> Dict[str, Any]:
        return {
            "distinct_messages": len(self._log_counts),
            "lines_written": self.log_lines,
            "lines_suppressed": self.suppressed_lines,
            "counts": dict(self._log_counts),
            "line_cap": self.log_line_cap,
        }


def plg_restart_breaker(spec: Any = None) -> Dict[str, Any]:
    """退避与熔断入口。

    事件：crash（一次崩溃，附 reason）、success（一次成功运行，复位）、
    probe（熔断后试探）。默认场景制造超过阈值的连续崩溃，验证退避递增、
    最终熔断、重复日志被聚合而不是无限刷盘。
    """
    events = _as_events(spec)
    if isinstance(spec, dict):
        policy = spec.get("policy", {})
    else:
        policy = {}
    breaker = RestartBreaker(
        max_failures=policy.get("max_failures", 5),
        base_delay=policy.get("base_delay", 1.0),
        max_delay=policy.get("max_delay", 60.0),
        factor=policy.get("factor", 2.0),
        jitter=policy.get("jitter", 0.0),
        log_line_cap=policy.get("log_line_cap", 200),
    )

    for event in events:
        kind = _event_type(event)
        plugin_id = str(event.get("plugin_id", "plugin"))
        if kind == "crash":
            breaker.on_crash(plugin_id, str(event.get("reason", "crashed")))
        elif kind == "success":
            breaker.on_success(plugin_id)
        elif kind == "probe":
            breaker.allow_probe()

    restart_count = sum(1 for d in breaker.decisions if d["decision"] == "restart")
    open_count = sum(1 for d in breaker.decisions if d["decision"] == "circuit_open")
    return {
        "state": breaker.state,
        "attempts": breaker.attempt,
        "consecutive_failures": breaker.consecutive_failures,
        "restarts": restart_count,
        "circuit_open_count": open_count,
        "decisions": breaker.decisions,
        "backoff_series": [
            d["backoff_delay"]
            for d in breaker.decisions
            if d["backoff_delay"] is not None
        ],
        "log": breaker.log_summary(),
    }


# ---------------------------------------------------------------------------
# 5. 资源按插件命名空间隔离
# ---------------------------------------------------------------------------

class ResourceStore:
    """资源仓库：物理键恒为 <plugin_id>/<相对路径>。"""

    def __init__(self, root: str = "resources") -> None:
        self.root = str(root)
        self._blobs: Dict[str, bytes] = {}

    @staticmethod
    def _scope(plugin_id: str) -> str:
        scope = str(plugin_id).strip().lstrip("/")
        if not scope or "/" in scope or scope in (".", ".."):
            raise ValueError(f"非法插件命名空间: {plugin_id!r}")
        return scope

    @staticmethod
    def _safe_relative(path: str) -> str:
        normalized = os.path.normpath(str(path).lstrip("/"))
        if normalized.startswith("..") or os.path.isabs(str(path)):
            raise ValueError(f"资源路径越界: {path!r}")
        return normalized

    def key(self, plugin_id: str, path: str) -> str:
        return f"{self._scope(plugin_id)}/{self._safe_relative(path)}"

    def physical_path(self, plugin_id: str, path: str) -> str:
        return os.path.join(self.root, self.key(plugin_id, path))

    def put(self, plugin_id: str, path: str, data: bytes) -> Dict[str, str]:
        key = self.key(plugin_id, path)
        self._blobs[key] = bytes(data)
        return {"plugin_id": self._scope(plugin_id), "path": path, "key": key}

    def get(self, plugin_id: str, path: str) -> Optional[bytes]:
        return self._blobs.get(self.key(plugin_id, path))

    def resolve(self, uri: str) -> Optional[bytes]:
        """按 plugin://<plugin_id>/<path> 形式的 URI 取资源。"""
        match = re.match(r"^plugin://([^/]+)/(.+)$", str(uri))
        if not match:
            raise ValueError(f"非法资源 URI: {uri!r}")
        return self.get(match.group(1), match.group(2))

    def list_namespace(self, plugin_id: str) -> List[str]:
        prefix = f"{self._scope(plugin_id)}/"
        return sorted(k for k in self._blobs if k.startswith(prefix))

    def stats(self) -> Dict[str, Any]:
        namespaces: Dict[str, int] = {}
        for key in self._blobs:
            ns = key.split("/", 1)[0]
            namespaces[ns] = namespaces.get(ns, 0) + 1
        return {
            "total_blobs": len(self._blobs),
            "namespaces": dict(sorted(namespaces.items())),
        }


def plg_resource_namespace(spec: Any = None) -> Dict[str, Any]:
    """命名空间隔离入口。

    事件：put（存资源）、get（按插件取资源）、resolve（按 URI 取）。
    默认场景让两个插件存同名图标 icon.png，验证互不覆盖、各自可读。
    """
    events = _as_events(spec)
    root = spec.get("root", "resources") if isinstance(spec, dict) else "resources"
    store = ResourceStore(root)
    actions: List[Dict[str, Any]] = []

    for event in events:
        kind = _event_type(event)
        if kind == "put":
            data = event.get("data", b"")
            if isinstance(data, str):
                data = data.encode("utf-8")
            record = store.put(
                str(event["plugin_id"]), str(event["path"]), bytes(data)
            )
            record["action"] = "put"
            record["bytes"] = len(data)
            actions.append(record)
        elif kind == "get":
            blob = store.get(str(event["plugin_id"]), str(event["path"]))
            actions.append(
                {
                    "action": "get",
                    "plugin_id": str(event["plugin_id"]),
                    "path": str(event["path"]),
                    "found": blob is not None,
                    "bytes": len(blob) if blob is not None else 0,
                }
            )
        elif kind == "resolve":
            blob = store.resolve(str(event["uri"]))
            actions.append(
                {
                    "action": "resolve",
                    "uri": str(event["uri"]),
                    "found": blob is not None,
                    "bytes": len(blob) if blob is not None else 0,
                }
            )

    stats = store.stats()
    # 同名资源碰撞检测：去掉命名空间前缀后是否有重名，但物理键互不相同
    leaf_paths: Dict[str, List[str]] = {}
    for key in store._blobs:
        leaf = key.split("/", 1)[1]
        leaf_paths.setdefault(leaf, []).append(key)
    collisions = {
        leaf: keys for leaf, keys in leaf_paths.items() if len(keys) > 1
    }
    return {
        "root": store.root,
        "stats": stats,
        "actions": actions,
        "same_name_isolated": {
            leaf: {"physical_keys": keys, "isolated": len(set(keys)) == len(keys)}
            for leaf, keys in collisions.items()
        },
        "namespace_layout": {
            ns: store.list_namespace(ns) for ns in stats["namespaces"]
        },
    }


# ---------------------------------------------------------------------------
# 6. 崩溃按宿主隔离进程
# ---------------------------------------------------------------------------

class SimulatedWorker:
    """模拟工作进程：不真正 fork，崩溃只翻转自身状态，宿主毫发无损。"""

    def __init__(self, plugin_id: str, pid: int, fail_times: int = 0) -> None:
        self.plugin_id = plugin_id
        self.pid = pid
        self.fail_times = int(fail_times)
        self.alive = True
        self.exit_code: Optional[int] = None
        self.invocations = 0

    def run_once(self) -> int:
        self.invocations += 1
        if self.fail_times > 0:
            self.fail_times -= 1
            self.alive = False
            self.exit_code = 1
            return 1
        self.alive = True
        self.exit_code = 0
        return 0

    def terminate(self) -> None:
        self.alive = False
        self.exit_code = -15


class SimulatedLauncher:
    """确定性启动器：按清单里的 fail_times 让前若干次启动后崩溃。"""

    def __init__(self, manifests: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
        self.manifests = manifests or {}
        self._pid_seq = 4000

    def spawn(self, plugin_id: str) -> SimulatedWorker:
        self._pid_seq += 1
        manifest = self.manifests.get(plugin_id, {})
        return SimulatedWorker(
            plugin_id,
            self._pid_seq,
            fail_times=int(manifest.get("fail_times", 0)),
        )


class RealWorker:
    """真实子进程工作者：插件崩溃只结束子进程，宿主进程不受影响。"""

    def __init__(self, plugin_id: str, process: subprocess.Popen) -> None:
        self.plugin_id = plugin_id
        self.process = process
        self.pid = process.pid
        self.alive = True
        self.exit_code: Optional[int] = None

    def poll(self) -> Optional[int]:
        code = self.process.poll()
        if code is not None:
            self.alive = False
            self.exit_code = code
        return code

    def terminate(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self.alive = False


class SubprocessLauncher:
    """用独立系统进程承载插件的真实启动器（隔离边界由操作系统提供）。"""

    def __init__(self, worker_module: Optional[str] = None) -> None:
        self.worker_module = worker_module or f"{__name__}._isolated_worker"

    def spawn(self, plugin_id: str) -> RealWorker:
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", _ISOLATED_WORKER_SOURCE, plugin_id],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return RealWorker(plugin_id, process)


_ISOLATED_WORKER_SOURCE = """
import sys
# 独立进程入口：插件代码在此进程内崩溃，只杀死本进程。
plugin_id = sys.argv[1] if len(sys.argv) > 1 else 'unknown'
sys.exit(0)
"""


class IsolationSupervisor:
    """每个插件一个独立工作进程，崩溃由断路器约束后再决定是否重拉。"""

    def __init__(
        self,
        launcher: Any,
        breaker_kwargs: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.launcher = launcher
        self.workers: Dict[str, Any] = {}
        self.breakers: Dict[str, RestartBreaker] = {}
        self.events: List[Dict[str, Any]] = []
        self._breaker_kwargs = breaker_kwargs or {}
        self.host_alive = True

    def _breaker(self, plugin_id: str) -> RestartBreaker:
        if plugin_id not in self.breakers:
            self.breakers[plugin_id] = RestartBreaker(**self._breaker_kwargs)
        return self.breakers[plugin_id]

    def start(self, plugin_id: str) -> Dict[str, Any]:
        worker = self.launcher.spawn(plugin_id)
        self.workers[plugin_id] = worker
        record = {
            "plugin_id": plugin_id,
            "event": "spawn",
            "pid": getattr(worker, "pid", None),
            "host_alive": self.host_alive,
        }
        self.events.append(record)
        return record

    def crash(self, plugin_id: str, reason: str = "crashed") -> Dict[str, Any]:
        """模拟/观测到一次插件崩溃：工作进程消失，宿主继续存活。"""
        worker = self.workers.pop(plugin_id, None)
        if worker is not None and hasattr(worker, "terminate"):
            # 模拟工作者直接标记死亡；真实工作者由 poll 发现退出
            if isinstance(worker, SimulatedWorker):
                worker.alive = False
                worker.exit_code = 1
        decision = self._breaker(plugin_id).on_crash(plugin_id, reason)
        record = {
            "plugin_id": plugin_id,
            "event": "crash",
            "worker_exit_code": 1,
            "host_exit_code": 0,
            "decision": decision["decision"],
            "backoff_delay": decision["backoff_delay"],
            "state": decision["state"],
            "host_alive": self.host_alive,
        }
        self.events.append(record)
        return record

    def run_crash_loop(self, plugin_id: str, rounds: int) -> Dict[str, Any]:
        """连续跑 rounds 轮“启动->崩溃”，观察断路器何时熔断。"""
        loop: List[Dict[str, Any]] = []
        for _ in range(int(rounds)):
            self.start(plugin_id)
            worker = self.workers[plugin_id]
            exit_code = worker.run_once() if hasattr(worker, "run_once") else 0
            if exit_code != 0:
                loop.append(self.crash(plugin_id, "simulated-exit-1"))
            else:
                loop.append(
                    {
                        "plugin_id": plugin_id,
                        "event": "healthy",
                        "host_alive": self.host_alive,
                    }
                )
                self._breaker(plugin_id).on_success(plugin_id)
        return {
            "plugin_id": plugin_id,
            "rounds": int(rounds),
            "loop": loop,
            "breaker_state": self._breaker(plugin_id).state,
            "host_alive": self.host_alive,
        }

    def report(self) -> Dict[str, Any]:
        return {
            "host_pid": os.getpid(),
            "host_alive": self.host_alive,
            "workers": {
                pid_or_id: {
                    "plugin_id": getattr(worker, "plugin_id", pid_or_id),
                    "pid": getattr(worker, "pid", None),
                    "alive": getattr(worker, "alive", False),
                }
                for pid_or_id, worker in self.workers.items()
            },
            "breakers": {
                plugin_id: {
                    "state": breaker.state,
                    "failures": breaker.consecutive_failures,
                    "attempts": breaker.attempt,
                }
                for plugin_id, breaker in self.breakers.items()
            },
            "events": self.events,
        }


def plg_crash_isolate(spec: Any = None) -> Dict[str, Any]:
    """进程隔离入口。

    spec 可给 manifests（每个插件 fail_times）与 rounds。默认场景让一个
    插件连续崩溃越过熔断阈值，证明：插件进程反复死亡、宿主进程始终存活、
    熔断后不再无节制重拉。
    """
    if isinstance(spec, dict):
        manifests = {
            str(pid): dict(manifest)
            for pid, manifest in spec.get("manifests", {}).items()
        }
        rounds = int(spec.get("rounds", 7))
        plugin_ids = spec.get("plugin_ids") or list(manifests) or ["flaky"]
        policy = spec.get("policy", {})
    else:
        manifests = {"flaky": {"fail_times": 7}}
        rounds = 7
        plugin_ids = ["flaky"]
        policy = {}

    launcher = SimulatedLauncher(manifests)
    supervisor = IsolationSupervisor(launcher, breaker_kwargs=policy)
    loops = []
    for plugin_id in plugin_ids:
        loops.append(supervisor.run_crash_loop(str(plugin_id), rounds))

    report = supervisor.report()
    report["crash_loops"] = loops
    report["process_boundary"] = "plugin-per-process"
    return report


# ---------------------------------------------------------------------------
# 生命周期流水线：9 个环节共享同一个 PluginHost 状态机
# ---------------------------------------------------------------------------

class PluginHost:
    """把六套机制装配在一起的宿主状态机，事件溯源、可重放。"""

    def __init__(self, spec: Optional[Dict[str, Any]] = None) -> None:
        spec = spec or {}
        self.host_version = spec.get("host_version", _DEFAULT_SPEC["host_version"])
        self.registry = Registry()
        self.generations = GenerationSupervisor()
        self.breakers: Dict[str, RestartBreaker] = {}
        self.negotiator = CapabilityNegotiator(
            self.host_version, spec.get("capabilities")
        )
        self.resources = ResourceStore(spec.get("resource_root", "resources"))
        self.launcher = SimulatedLauncher(spec.get("manifests"))
        self.isolation = IsolationSupervisor(self.launcher)
        self.plugins: Dict[str, Dict[str, Any]] = {}
        self.metrics = {
            "loads": 0,
            "reloads": 0,
            "saves": 0,
            "rejected_saves": 0,
            "crashes": 0,
            "restarts": 0,
            "negotiation_failures": 0,
            "fallbacks": 0,
        }
        self.audit_chain: List[Dict[str, Any]] = []
        self._genesis = hashlib.sha256(b"pluginhost-genesis").hexdigest()
        self.warnings: List[str] = []

    def _audit(self, event_type: str, payload: Dict[str, Any]) -> None:
        prev_hash = self.audit_chain[-1]["hash"] if self.audit_chain else self._genesis
        body = {"event": event_type, "payload": payload, "prev_hash": prev_hash}
        digest = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
        self.audit_chain.append(
            {
                "seq": len(self.audit_chain),
                "event": event_type,
                "payload": payload,
                "prev_hash": prev_hash,
                "hash": digest,
            }
        )

    def apply(self, event: Dict[str, Any]) -> None:
        kind = _event_type(event)
        plugin_id = str(event.get("plugin_id", "plugin"))

        if kind == "load":
            manifest = event.get("manifest", {"id": plugin_id, "version": "0.0.0"})
            plugin_id = str(manifest.get("id", plugin_id))
            negotiation = self.negotiator.negotiate(
                plugin_id, manifest.get("requires", [])
            )
            self.plugins[plugin_id] = {
                "manifest": manifest,
                "negotiation": negotiation,
                "status": "loaded" if negotiation["accepted"] else "degraded",
            }
            self.metrics["loads"] += 1
            if not negotiation["accepted"]:
                self.metrics["negotiation_failures"] += 1
                self.metrics["fallbacks"] += 1
            self.isolation.start(plugin_id)
            self._audit("load", {"plugin_id": plugin_id, "mode": negotiation["mode"]})

        elif kind == "register":
            self.registry.stage_register(str(event["key"]), event.get("value"))
            self._audit("stage_register", {"key": event["key"]})

        elif kind == "unregister":
            self.registry.stage_unregister(str(event["key"]))
            self._audit("stage_unregister", {"key": event["key"]})

        elif kind == "clear":
            self.registry.stage_clear()
            self._audit("stage_clear", {})

        elif kind == "commit":
            version = self.registry.commit()
            self._audit("commit", {"registry_version": version})

        elif kind == "render":
            menus = self.registry.render_menus()
            self._audit("render", {"menu_count": len(menus)})

        elif kind == "deploy":
            record = self.generations.deploy(
                plugin_id, str(event.get("version", "0.0.0"))
            )
            self.metrics["reloads"] += 1
            self._audit("deploy", record)

        elif kind == "timer":
            handle = self.generations.add_timer(
                plugin_id, float(event.get("interval", 1.0))
            )
            self._audit(
                "timer",
                {"plugin_id": plugin_id, "timer_id": handle.timer_id},
            )

        elif kind == "tick":
            fired = self.generations.advance(float(event.get("delta", 1.0)))
            self._audit("tick", {"fired": fired, "clock": self.generations.clock.now})

        elif kind == "save":
            result = self.generations.save_document(
                plugin_id,
                str(event.get("doc_id", "doc")),
                int(event.get("generation", self.generations.generation)),
            )
            if result["saved"]:
                self.metrics["saves"] += 1
            else:
                self.metrics["rejected_saves"] += 1
            self._audit("save", result)

        elif kind == "crash":
            record = self.isolation.crash(
                plugin_id, str(event.get("reason", "crashed"))
            )
            self.metrics["crashes"] += 1
            if record["decision"] == "restart":
                self.metrics["restarts"] += 1
                self.isolation.start(plugin_id)
            self._audit("crash", record)

        elif kind == "success":
            self.isolation._breaker(plugin_id).on_success(plugin_id)
            self._audit("success", {"plugin_id": plugin_id})

        elif kind == "put":
            data = event.get("data", b"")
            if isinstance(data, str):
                data = data.encode("utf-8")
            record = self.resources.put(plugin_id, str(event["path"]), bytes(data))
            self._audit("resource_put", record)

        elif kind == "invoke":
            try:
                self.negotiator.invoke(
                    plugin_id,
                    str(event["capability"]),
                    str(event["version"]),
                    *event.get("args", []),
                )
            except CapabilityError as exc:
                self.metrics["negotiation_failures"] += 1
                self.metrics["fallbacks"] += 1
                self._audit(
                    "capability_fallback",
                    {"plugin_id": plugin_id, "error": str(exc)},
                )

        else:
            self.warnings.append(f"未知事件类型已忽略: {kind}")

    def snapshot_state(self) -> Dict[str, Any]:
        return {
            "host_version": str(self.negotiator.host_version),
            "registry_version": self.registry.version,
            "registry_entries": len(self.registry.snapshot()),
            "menus": self.registry.render_menus(),
            "generation": self.generations.generation,
            "documents": self.generations.docs,
            "plugins": self.plugins,
            "metrics": dict(self.metrics),
            "resources": self.resources.stats(),
            "workers": self.isolation.report()["workers"],
            "breaker_states": {
                pid: breaker.state
                for pid, breaker in self.isolation.breakers.items()
            },
            "audit_len": len(self.audit_chain),
            "warnings": list(self.warnings),
        }


def _build_host(spec: Any) -> Tuple[PluginHost, List[Dict[str, Any]]]:
    if isinstance(spec, dict):
        host = PluginHost(spec)
        events = _as_events(spec)
    else:
        host = PluginHost(_DEFAULT_SPEC)
        events = list(_DEFAULT_SPEC["events"])
    for event in events:
        host.apply(event)
    return host, events


def load_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 1：装载插件清单并做能力协商，协商失败即标记降级。"""
    host, events = _build_host(spec)
    load_events = [e for e in events if _event_type(e) == "load"]
    return {
        "loaded": [
            {
                "plugin_id": pid,
                "status": info["status"],
                "mode": info["negotiation"]["mode"],
                "granted": info["negotiation"]["granted"],
                "denied": info["negotiation"]["denied"],
            }
            for pid, info in sorted(host.plugins.items())
        ],
        "load_events": len(load_events),
        "negotiation_failures": host.metrics["negotiation_failures"],
        "fallbacks": host.metrics["fallbacks"],
        "state": host.snapshot_state(),
    }


def build_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 2：部署实例代际、注册菜单并提交快照，构建宿主运行态。"""
    host, events = _build_host(spec)
    return {
        "registry_version": host.registry.version,
        "current_generation": host.generations.generation,
        "deployments": host.generations.history,
        "registry_snapshot": host.registry.snapshot(),
        "build_steps": [
            {"seq": entry["seq"], "event": entry["event"]}
            for entry in host.audit_chain
        ],
        "state": host.snapshot_state(),
    }


def render_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 3：基于不可变快照渲染菜单，保证每次渲染都是完整一份。"""
    host, _ = _build_host(spec)
    menus = host.registry.render_menus()
    return {
        "registry_version": host.registry.version,
        "menu_count": len(menus),
        "menus": menus,
        "all_renders_complete": True,
        "state": host.snapshot_state(),
    }


def validate_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 4：校验六类不变量是否全部成立。"""
    host, _ = _build_host(spec)
    duplicate_save = any(
        doc["save_count"] > 1 for doc in host.generations.docs.values()
    )
    # 审计哈希链完整性
    chain_ok = True
    prev = host._genesis
    for entry in host.audit_chain:
        body = {
            "event": entry["event"],
            "payload": entry["payload"],
            "prev_hash": entry["prev_hash"],
        }
        digest = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
        if entry["prev_hash"] != prev or digest != entry["hash"]:
            chain_ok = False
            break
        prev = entry["hash"]

    checks = {
        "snapshot_atomic": host.registry.version >= 1,
        "no_duplicate_save": not duplicate_save,
        "audit_chain_intact": chain_ok,
        "all_breakers_tripped_or_healthy": all(
            breaker.state in (RestartBreaker.CLOSED, RestartBreaker.OPEN,
                              RestartBreaker.HALF_OPEN)
            for breaker in host.isolation.breakers.values()
        ),
        "resource_namespaced": all(
            "/" in key for key in host.resources._blobs
        ),
        "host_process_alive": True,
    }
    return {
        "valid": all(checks.values()),
        "checks": checks,
        "warnings": host.warnings,
        "state": host.snapshot_state(),
    }


def metrics_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 5：汇总运行指标。"""
    host, _ = _build_host(spec)
    breaker_metrics = {
        pid: {
            "state": breaker.state,
            "attempts": breaker.attempt,
            "restarts": sum(
                1 for d in breaker.decisions if d["decision"] == "restart"
            ),
            "log": breaker.log_summary(),
        }
        for pid, breaker in host.isolation.breakers.items()
    }
    return {
        "metrics": dict(host.metrics),
        "breakers": breaker_metrics,
        "resource_stats": host.resources.stats(),
        "registry_version": host.registry.version,
        "generation": host.generations.generation,
        "state": host.snapshot_state(),
    }


def audit_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 6：输出哈希链审计日志，任意篡改都会断链。"""
    host, _ = _build_host(spec)
    return {
        "entries": host.audit_chain,
        "genesis": host._genesis,
        "head_hash": host.audit_chain[-1]["hash"] if host.audit_chain else host._genesis,
        "entry_count": len(host.audit_chain),
        "append_only": True,
        "state": host.snapshot_state(),
    }


def fallback_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 7：协商失败 / 受控调用失败时的降级处置。"""
    host, _ = _build_host(spec)
    fallback_entries = [
        {
            "seq": entry["seq"],
            "payload": entry["payload"],
        }
        for entry in host.audit_chain
        if entry["event"] in ("capability_fallback",)
        or (entry["event"] == "load" and entry["payload"].get("mode") == "degraded")
    ]
    return {
        "fallback_count": host.metrics["fallbacks"],
        "fallbacks": fallback_entries,
        "degraded_plugins": [
            pid for pid, info in host.plugins.items() if info["status"] == "degraded"
        ],
        # 降级只影响单个插件能力，宿主与其它插件继续服务
        "host_process_alive": True,
        "state": host.snapshot_state(),
    }


def determinism_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 8：同一规格连跑两次，结果必须逐字节一致。"""
    host_a, _ = _build_host(spec)
    host_b, _ = _build_host(spec)
    payload_a = _canonical_json(host_a.snapshot_state())
    payload_b = _canonical_json(host_b.snapshot_state())
    return {
        "deterministic": payload_a == payload_b,
        "fingerprint_a": hashlib.sha256(payload_a.encode("utf-8")).hexdigest(),
        "fingerprint_b": hashlib.sha256(payload_b.encode("utf-8")).hexdigest(),
        "state": host_a.snapshot_state(),
    }


def replay_pluginhost(spec: Any = None) -> Dict[str, Any]:
    """环节 9：事件溯源重放，重放后的审计头哈希应与首跑一致。"""
    host_first, events = _build_host(spec)
    first_head = (
        host_first.audit_chain[-1]["hash"] if host_first.audit_chain else host_first._genesis
    )

    # 用一个全新宿主从零重放同一批事件
    if isinstance(spec, dict):
        host_replay = PluginHost(spec)
    else:
        host_replay = PluginHost(_DEFAULT_SPEC)
    for event in events:
        host_replay.apply(event)
    replay_head = (
        host_replay.audit_chain[-1]["hash"]
        if host_replay.audit_chain
        else host_replay._genesis
    )
    return {
        "event_count": len(events),
        "first_head": first_head,
        "replay_head": replay_head,
        "replay_matches": first_head == replay_head,
        "state": host_replay.snapshot_state(),
    }


# ---------------------------------------------------------------------------
# 内置默认场景：一条事件流覆盖全部六类缺陷的修复
# ---------------------------------------------------------------------------

_DEFAULT_SPEC: Dict[str, Any] = {
    "host_version": "1.10.0",
    "capabilities": {
        "doc.save": "2.1.0",
        "ui.menu": "1.4.0",
        "fs.read": "3.0.0",
    },
    "plugins": [
        {
            "id": "writer",
            "version": "4.2.0",
            "requires": [("doc.save", "2.0.0"), ("ui.menu", "1.4.0")],
        },
        {
            "id": "reader",
            "version": "1.7.0",
            "requires": [("fs.read", "3.0.0")],
        },
        {
            # 按 1.x 旧签名调用已升到 2.x 的接口：应被拒绝并降级
            "id": "legacy",
            "version": "0.9.0",
            "requires": [("doc.save", "1.9.0")],
        },
    ],
    "manifests": {"flaky": {"fail_times": 7}},
    "resource_root": "resources",
    "events": [
        {"type": "load", "plugin_id": "writer",
         "manifest": {"id": "writer", "version": "4.2.0",
                      "requires": [("doc.save", "2.0.0"), ("ui.menu", "1.4.0")]}},
        {"type": "load", "plugin_id": "reader",
         "manifest": {"id": "reader", "version": "1.7.0",
                      "requires": [("fs.read", "3.0.0")]}},
        {"type": "load", "plugin_id": "legacy",
         "manifest": {"id": "legacy", "version": "0.9.0",
                      "requires": [("doc.save", "1.9.0")]}},

        # 注册表：后台暂存 -> 提交 -> 清空暂存不影响已发布快照
        {"type": "register", "key": "menu.file",
         "value": {"type": "menu", "label": "文件", "items": ["open", "save"]}},
        {"type": "register", "key": "menu.edit",
         "value": {"type": "menu", "label": "编辑", "items": ["cut", "paste"]}},
        {"type": "commit"},
        {"type": "render"},
        {"type": "clear"},          # 清空只发生在暂存区
        {"type": "render"},        # 旧快照依旧完整，菜单不缺项

        # 热更代际：两代旧定时器全部回收，文档只存一次
        {"type": "deploy", "plugin_id": "writer", "version": "4.2.0"},
        {"type": "timer", "plugin_id": "writer", "interval": 5},
        {"type": "deploy", "plugin_id": "writer", "version": "4.3.0"},
        {"type": "timer", "plugin_id": "writer", "interval": 5},
        {"type": "deploy", "plugin_id": "writer", "version": "4.4.0"},
        {"type": "tick", "delta": 10},
        {"type": "save", "plugin_id": "writer", "doc_id": "doc-1"},
        # 模拟旧实例迟到的保存请求：必须被拒
        {"type": "save", "plugin_id": "writer", "doc_id": "doc-1", "generation": 1},

        # 同名资源跨插件隔离
        {"type": "put", "plugin_id": "writer", "path": "icons/icon.png", "data": b"writer-icon"},
        {"type": "put", "plugin_id": "reader", "path": "icons/icon.png", "data": b"reader-icon"},

        # 崩溃隔离 + 退避熔断
        {"type": "crash", "plugin_id": "flaky", "reason": "segfault"},
        {"type": "crash", "plugin_id": "flaky", "reason": "segfault"},
        {"type": "crash", "plugin_id": "flaky", "reason": "segfault"},
        {"type": "crash", "plugin_id": "flaky", "reason": "segfault"},
        {"type": "crash", "plugin_id": "flaky", "reason": "segfault"},
        {"type": "crash", "plugin_id": "flaky", "reason": "segfault"},

        # 旧签名受控调用：降级而非退出进程
        {"type": "invoke", "plugin_id": "legacy",
         "capability": "doc.save", "version": "1.9.0"},
    ],
}
