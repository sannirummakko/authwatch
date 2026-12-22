from fastapi.testclient import TestClient

from app.api.main import create_app


def make_client(tmp_path):
    return TestClient(create_app(f"sqlite:///{tmp_path / 'dash.db'}"))


def test_dashboard_is_served_with_strict_csp(tmp_path):
    r = make_client(tmp_path).get("/")
    assert r.status_code == 200 and "authwatch" in r.text
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"


def test_static_assets_are_served(tmp_path):
    c = make_client(tmp_path)
    for path in ("/static/app.js", "/static/app.css", "/static/vendor/chart.umd.js"):
        assert c.get(path).status_code == 200


def test_dashboard_script_never_uses_innerhtml():
    from app.api.main import STATIC_DIR

    assert "innerHTML" not in (STATIC_DIR / "app.js").read_text().replace("never innerHTML", "")


def test_api_docs_are_not_blocked_by_dashboard_csp(tmp_path):
    assert "content-security-policy" not in make_client(tmp_path).get("/docs").headers
