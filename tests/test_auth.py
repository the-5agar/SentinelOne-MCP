"""Entra ID auth is on only in production and fails closed when misconfigured."""

import pytest
from fastmcp.server.auth.providers.azure import AzureProvider

from conftest import FakeAsyncS1Client
from sentinelone_mcp.auth import AuthConfigError, build_auth_provider, is_production
from sentinelone_mcp.server import create_server

PROD_ENV = {
    "APP_ENV": "production",
    "AZURE_TENANT_ID": "00000000-0000-0000-0000-000000000001",
    "AZURE_CLIENT_ID": "00000000-0000-0000-0000-000000000002",
    "AZURE_CLIENT_SECRET": "test-secret",
    "AZURE_REQUIRED_SCOPES": "access_as_user, read",
    "SERVER_BASE_URL": "https://triage.example.test/",
}


class TestBuildAuthProvider:
    @pytest.mark.parametrize("env", [{}, {"APP_ENV": "development"}, {"APP_ENV": ""}])
    def test_disabled_outside_production(self, env):
        assert not is_production(env)
        assert build_auth_provider(env) is None

    def test_production_returns_azure_provider(self):
        provider = build_auth_provider({**PROD_ENV, "APP_ENV": " Production "})
        assert isinstance(provider, AzureProvider)

    @pytest.mark.parametrize("name", [k for k in PROD_ENV if k != "APP_ENV"])
    def test_missing_setting_fails_closed(self, name):
        env = {k: v for k, v in PROD_ENV.items() if k != name}
        with pytest.raises(AuthConfigError, match=name):
            build_auth_provider(env)

    def test_http_base_url_rejected(self):
        env = {**PROD_ENV, "SERVER_BASE_URL": "http://triage.example.test"}
        with pytest.raises(AuthConfigError, match="https"):
            build_auth_provider(env)

    def test_blank_scopes_rejected(self):
        with pytest.raises(AuthConfigError, match="scope"):
            build_auth_provider({**PROD_ENV, "AZURE_REQUIRED_SCOPES": " , "})


class TestCreateServer:
    def test_no_auth_by_default(self, monkeypatch):
        monkeypatch.delenv("APP_ENV", raising=False)
        assert create_server(FakeAsyncS1Client).auth is None

    def test_production_env_enables_auth(self, monkeypatch):
        for key, value in PROD_ENV.items():
            monkeypatch.setenv(key, value)
        assert isinstance(create_server(FakeAsyncS1Client).auth, AzureProvider)

    def test_production_without_config_refuses_to_start(self, monkeypatch):
        monkeypatch.setenv("APP_ENV", "production")
        for name in PROD_ENV:
            if name != "APP_ENV":
                monkeypatch.delenv(name, raising=False)
        with pytest.raises(AuthConfigError):
            create_server(FakeAsyncS1Client)
