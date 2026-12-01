import pytest
import desktop.pluginhost as mod

CASES = [
    ("plg_registry_snapshot", (1,)),
    ("plg_instance_generation", (1,)),
    ("plg_restart_breaker", (1,)),
    ("plg_capability_negotiate", (1,)),
    ("plg_resource_namespace", (1,)),
    ("plg_crash_isolate", (1,)),
    ("load_pluginhost", (1,)),
    ("build_pluginhost", (1,)),
    ("render_pluginhost", (1,)),
    ("validate_pluginhost", (1,)),
    ("metrics_pluginhost", (1,)),
    ("audit_pluginhost", (1,)),
    ("fallback_pluginhost", (1,)),
    ("determinism_pluginhost", (1,)),
    ("replay_pluginhost", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
