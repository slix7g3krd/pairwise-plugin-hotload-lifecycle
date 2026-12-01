# pairwise-plugin-hotload-lifecycle

## 领域

应用开发

## 主题

插件热更新代际与接口协商

## 说明

注册表按快照切换、热更按实例代际回收、接口按能力协商。

## 目录

- `desktop/__init__.py`
- `desktop/pluginhost.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_pluginhost.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
