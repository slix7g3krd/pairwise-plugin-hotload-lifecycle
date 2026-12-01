# pairwise-plugin-hotload-lifecycle

## 领域

应用开发

## 主题

插件热更新代际与接口协商

## 说明

注册表按快照切换、热更按实例代际回收、接口按能力协商。

`desktop/pluginhost.py` 针对六类缺陷提供机制级修复（仅依赖标准库）：

| 缺陷 | 修复机制 | 核心实现 |
| --- | --- | --- |
| 后台注册与主线程读注册表竞争，读到一半被清空导致菜单缺项 | 注册表按快照切换 | `Registry`：写暂存区 + 不可变快照 + 原子换指针，`plg_registry_snapshot` |
| 热更后旧实例定时器不停，同一文档被保存两次 | 热更按实例代际回收 | `GenerationSupervisor` / `PluginInstance`：部署即晋升代际，旧实例退役并撤销全部定时器，非当前代际的保存请求直接拒绝，`plg_instance_generation` |
| 崩溃后固定次数重启形成崩溃循环，写满日志、拖慢启动 | 重启按退避与熔断 | `RestartBreaker`：指数退避（含抖动）+ 连续失败熔断 + 半开试探 + 重复崩溃日志聚合限幅，`plg_restart_breaker` |
| 版本按字符串比较，次版本改签名后插件按旧签名调用拖死宿主 | 接口按能力协商 | `SemVer` + `CapabilityNegotiator`：语义版本与能力清单协商，签名不兼容抛受控的 `CapabilityError` 并降级，宿主进程不退出，`plg_capability_negotiate` |
| 两个插件打包同名资源，后装覆盖先装图标 | 资源按插件命名空间隔离 | `ResourceStore`：物理键恒为 `<plugin_id>/<path>`，带路径穿越防护，`plg_resource_namespace` |
| 插件崩溃带走宿主进程 | 崩溃按宿主隔离进程 | `IsolationSupervisor`：每插件独立工作进程（`SimulatedLauncher` 可测，`SubprocessLauncher` 为真实子进程），崩溃只死工作进程，重拉受断路器约束，`plg_crash_isolate` |

九个生命周期环节把上述机制串成事件溯源流水线，共享同一个 `PluginHost`
状态机，同规格可确定性重放、审计日志带 SHA-256 哈希链：

`load -> build -> render -> validate -> metrics -> audit -> fallback ->
determinism -> replay`

所有公共函数接受任意单个参数：`dict`/`list` 为场景规格，其它类型（含
测试传入的 `int`）使用内置默认场景 `_DEFAULT_SPEC`，始终返回结构化的非
None 结果。

## 目录

- `desktop/__init__.py`
- `desktop/pluginhost.py`：15 个公共函数 + 支撑类，全部已实现
- `tests/test_pluginhost.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

结果：15 个用例全部通过。
