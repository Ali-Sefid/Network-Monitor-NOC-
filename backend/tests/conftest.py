import pytest

from app.auth_api import require_monitor_access
from app.main import app


@pytest.fixture(autouse=True)
def isolate_existing_monitor_tests(monkeypatch, request):
    """Keep legacy monitoring tests focused on their endpoint behavior."""
    if request.node.get_closest_marker("auth_enabled") is None:
        monkeypatch.setitem(app.dependency_overrides, require_monitor_access, lambda: None)
