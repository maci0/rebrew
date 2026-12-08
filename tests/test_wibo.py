"""Tests for wibo download and runner integration helpers."""

import hashlib
import json
import stat
import sys
from types import SimpleNamespace
from typing import Self, cast
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest

import rebrew.wibo as wibo_mod
from rebrew.doctor import check_runner
from rebrew.doctor.checks import OK, WARN
from rebrew.wibo import _WIBO_API_URL, _wibo_asset_name, download_wibo, find_wibo
lazy from rebrew.config import ProjectConfig


class _FakeHTTPResponse:
    """Minimal mock for httpx.Response."""

    def __init__(self, payload: str | bytes, status_code: int = 200) -> None:
        if isinstance(payload, str):
            self.content = payload.encode("utf-8")
            self.text = payload
        else:
            self.content = payload
            self.text = payload.decode("utf-8", errors="replace")
        self.status_code = status_code
        self.headers: dict[str, str] = {}
        self.closed = False

    def json(self) -> dict[str, object]:
        parsed: dict[str, object] = json.loads(self.text)
        return parsed

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def close(self) -> None:
        self.closed = True

    def iter_bytes(self) -> Iterator[bytes]:
        yield self.content

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _release_payload(digest: str) -> str:
    """Build the GitHub release metadata payload used by download_wibo tests."""
    return json.dumps(
        {
            "tag_name": wibo_mod._WIBO_VERSION,
            "assets": [
                {
                    "name": "wibo-x86_64",
                    "browser_download_url": (
                        f"https://github.com/decompals/wibo/releases/download/{wibo_mod._WIBO_VERSION}/wibo-x86_64"
                    ),
                    "digest": f"sha256:{digest}",
                }
            ],
        }
    )


def _pin_wibo(monkeypatch: pytest.MonkeyPatch, digest: str) -> None:
    """Pin the in-tree wibo digest to *digest* so a fake binary verifies."""
    monkeypatch.setattr(wibo_mod, "_WIBO_SHA256", {"wibo-x86_64": digest, "wibo-i686": digest})


def _mock_wibo_http(monkeypatch: pytest.MonkeyPatch, payload: str, binary: bytes) -> None:
    """Patch platform + httpx.stream so download_wibo fetches *payload*/*binary*."""
    _pin_wibo(monkeypatch, hashlib.sha256(binary).hexdigest())
    monkeypatch.setattr(sys, "platform", "linux", raising=False)
    monkeypatch.setattr("platform.machine", lambda: "x86_64")

    def _fake_httpx_stream(_method: str, url: str, **kwargs: object) -> _FakeHTTPResponse:
        if url == _WIBO_API_URL:
            return _FakeHTTPResponse(payload)
        return _FakeHTTPResponse(binary)

    monkeypatch.setattr("httpx.stream", _fake_httpx_stream)


class TestWiboAssetName:
    def test_linux_x86_64(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        assert _wibo_asset_name() == "wibo-x86_64"

    def test_linux_i686(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "i686")
        assert _wibo_asset_name() == "wibo-i686"

    def test_darwin_unsupported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "darwin", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "arm64")
        with pytest.raises(RuntimeError, match="Linux x86_64 or i686"):
            _wibo_asset_name()

    def test_linux_aarch64_unsupported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "aarch64")
        with pytest.raises(RuntimeError, match="Linux x86_64 or i686"):
            _wibo_asset_name()

    def test_unsupported_platform(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "win32", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "AMD64")
        with pytest.raises(RuntimeError, match="Unsupported platform"):
            _wibo_asset_name()


class TestFindWibo:
    def test_not_found(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.wibo.shutil.which", lambda _name: None)
        assert find_wibo(tmp_path) is None

    def test_none_root_returns_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.wibo.shutil.which", lambda _n: None)
        assert find_wibo(None) is None

    def test_found_in_path(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        path_wibo = tmp_path / "wibo"
        path_wibo.write_bytes(b"binary")
        monkeypatch.setattr("rebrew.wibo.shutil.which", lambda _name: str(path_wibo))
        assert find_wibo(tmp_path) == path_wibo

    def test_found_project_local(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.wibo.shutil.which", lambda _name: None)
        local_wibo = tmp_path / "tools" / "wibo"
        local_wibo.parent.mkdir(parents=True)
        local_wibo.write_bytes(b"binary")
        assert find_wibo(tmp_path) == local_wibo


class TestDownloadWibo:
    def test_downloads_and_makes_executable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dest = tmp_path / "tools" / "wibo"
        fake_binary = b"fake-wibo-binary"
        digest = hashlib.sha256(fake_binary).hexdigest()
        _mock_wibo_http(monkeypatch, _release_payload(digest), fake_binary)

        version = download_wibo(dest)
        assert version == wibo_mod._WIBO_VERSION
        assert dest.read_bytes() == fake_binary
        mode = dest.stat().st_mode
        assert mode & stat.S_IXUSR

    def test_rerun_with_pinned_dest_skips_fetch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Second execution with pinned bytes at dest makes no network call."""
        dest = tmp_path / "tools" / "wibo"
        fake_binary = b"fake-wibo-binary"
        digest = hashlib.sha256(fake_binary).hexdigest()
        _mock_wibo_http(monkeypatch, _release_payload(digest), fake_binary)
        assert download_wibo(dest) == wibo_mod._WIBO_VERSION

        def _boom(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("second run fetched instead of reusing pinned dest")

        monkeypatch.setattr("httpx.stream", _boom)
        assert download_wibo(dest) == wibo_mod._WIBO_VERSION
        assert dest.read_bytes() == fake_binary

    def test_wrong_bytes_at_dest_refetch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A dest holding other bytes is not the idempotency key: fetch proceeds."""
        dest = tmp_path / "tools" / "wibo"
        dest.parent.mkdir(parents=True)
        dest.write_bytes(b"stale-other-binary")
        fake_binary = b"fake-wibo-binary"
        digest = hashlib.sha256(fake_binary).hexdigest()
        _mock_wibo_http(monkeypatch, _release_payload(digest), fake_binary)

        assert download_wibo(dest) == wibo_mod._WIBO_VERSION
        assert dest.read_bytes() == fake_binary

    def test_sha256_verification_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dest = tmp_path / "tools" / "wibo"
        _mock_wibo_http(monkeypatch, _release_payload("0" * 64), b"wrong-binary")
        # Payload digest and pin agree (both zero); the fetched bytes do not.
        _pin_wibo(monkeypatch, "0" * 64)

        with pytest.raises(RuntimeError, match="SHA256 mismatch"):
            download_wibo(dest)
        assert not dest.exists()

    def test_metadata_digest_off_pin_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A republished asset whose metadata digest moved off the pin."""
        dest = tmp_path / "tools" / "wibo"
        binary = b"republished-binary"
        _mock_wibo_http(monkeypatch, _release_payload(hashlib.sha256(binary).hexdigest()), binary)
        _pin_wibo(monkeypatch, "0" * 64)

        with pytest.raises(RuntimeError, match="does not match the in-tree pin"):
            download_wibo(dest)
        assert not dest.exists()

    def test_release_tag_off_pin_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A newer ``latest`` tag must not ride the pinned digest table."""
        dest = tmp_path / "tools" / "wibo"
        binary = b"newer-wibo"
        payload = _release_payload(hashlib.sha256(binary).hexdigest()).replace(
            wibo_mod._WIBO_VERSION, "9.9.9"
        )
        _mock_wibo_http(monkeypatch, payload, binary)

        with pytest.raises(RuntimeError, match="does not match the pinned"):
            download_wibo(dest)
        assert not dest.exists()

    def test_an_asset_over_the_cap_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The digest matches, so only the body cap can refuse it."""
        dest = tmp_path / "tools" / "wibo"
        binary = b"x" * 17
        _mock_wibo_http(monkeypatch, _release_payload(hashlib.sha256(binary).hexdigest()), binary)
        monkeypatch.setattr(wibo_mod, "_MAX_WIBO_DOWNLOAD_BYTES", 16)

        with pytest.raises(wibo_mod.WiboError, match="wibo asset exceeds 16 bytes"):
            download_wibo(dest)
        assert not dest.exists()

    def test_release_metadata_over_the_cap_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _mock_wibo_http(monkeypatch, _release_payload("0" * 64), b"")
        monkeypatch.setattr(wibo_mod, "_MAX_WIBO_METADATA_BYTES", 16)

        with pytest.raises(wibo_mod.WiboError, match="wibo release metadata exceeds 16 bytes"):
            download_wibo(tmp_path / "tools" / "wibo")

    def test_missing_asset_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        dest = tmp_path / "tools" / "wibo"
        payload = json.dumps({"tag_name": wibo_mod._WIBO_VERSION, "assets": []})

        monkeypatch.setattr(sys, "platform", "linux", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr(
            "httpx.stream",
            lambda _method, _url, **kwargs: _FakeHTTPResponse(payload),
        )

        with pytest.raises(RuntimeError, match="asset not found"):
            download_wibo(dest)

    def test_invalid_release_json_has_context(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dest = tmp_path / "tools" / "wibo"
        monkeypatch.setattr(
            "httpx.stream",
            lambda _method, _url, **kwargs: _FakeHTTPResponse("{not json"),
        )

        with pytest.raises(RuntimeError, match="Invalid JSON in wibo release metadata"):
            download_wibo(dest)

    def test_failed_atomic_write_leaves_no_temp_or_dest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dest = tmp_path / "tools" / "wibo"
        fake_binary = b"fake-wibo-binary"
        digest = hashlib.sha256(fake_binary).hexdigest()
        _mock_wibo_http(monkeypatch, _release_payload(digest), fake_binary)

        def _failing_replace(_src: object, _dst: object) -> None:
            raise OSError("replace failed")

        monkeypatch.setattr("rebrew.utils.os.replace", _failing_replace)

        with pytest.raises(OSError, match="replace failed"):
            download_wibo(dest)

        assert not dest.exists()
        assert not list(dest.parent.glob("*.tmp"))


class TestDoctorCheckRunner:
    def test_no_runner_passes(self, tmp_path: Path) -> None:
        cfg = cast("ProjectConfig", SimpleNamespace(compiler_runner="", root=tmp_path))
        result = check_runner(cfg)
        assert result.status == OK
        assert "No runner configured" in result.message

    def test_wibo_found_passes(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        found = tmp_path / "tools" / "wibo"
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda _name: None)
        monkeypatch.setattr("rebrew.wibo.find_wibo", lambda _root: found)
        cfg = cast("ProjectConfig", SimpleNamespace(compiler_runner="wibo", root=tmp_path))
        result = check_runner(cfg)
        assert result.status == OK
        assert str(found) in result.message

    def test_wibo_missing_warns(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda _name: None)
        monkeypatch.setattr("rebrew.wibo.find_wibo", lambda _root: None)
        cfg = cast("ProjectConfig", SimpleNamespace(compiler_runner="wibo", root=tmp_path))
        result = check_runner(cfg)
        assert result.status == WARN
        assert "install-wibo" in result.fix

    def test_wine_passes(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.doctor.shutil.which", lambda _name: None)
        cfg = cast("ProjectConfig", SimpleNamespace(compiler_runner="wine", root=tmp_path))
        result = check_runner(cfg)
        assert result.status == OK
        assert "checked by compiler check" in result.message


class TestDownloadWiboErrors:
    def _meta(self, payload: object) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(json.dumps(payload))

    def test_metadata_fetch_failure(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        def boom(_method: str, url: str, **kw: object) -> _FakeHTTPResponse:
            raise httpx.HTTPError("net down")

        monkeypatch.setattr("httpx.stream", boom)
        with pytest.raises(RuntimeError, match="Failed to fetch wibo release metadata"):
            wibo_mod.download_wibo(tmp_path / "wibo")

    def test_metadata_not_dict(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("httpx.stream", lambda _method, url, **kw: self._meta([1, 2]))
        with pytest.raises(RuntimeError, match="Invalid wibo release metadata response"):
            wibo_mod.download_wibo(tmp_path / "wibo")

    def test_assets_not_a_list(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "httpx.stream",
            lambda _method, url, **kw: self._meta(
                {"tag_name": wibo_mod._WIBO_VERSION, "assets": "nope"}
            ),
        )
        with pytest.raises(RuntimeError, match="assets is not a list"):
            wibo_mod.download_wibo(tmp_path / "wibo")

    def test_missing_download_url(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "httpx.stream",
            lambda _method, url, **kw: self._meta(
                {
                    "tag_name": wibo_mod._WIBO_VERSION,
                    "assets": [
                        {"name": wibo_mod._wibo_asset_name(), "digest": "sha256:" + "ab" * 32}
                    ],
                }
            ),
        )
        with pytest.raises(RuntimeError, match="missing download URL"):
            wibo_mod.download_wibo(tmp_path / "wibo")

    def test_missing_digest(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "httpx.stream",
            lambda _method, url, **kw: self._meta(
                {
                    "tag_name": wibo_mod._WIBO_VERSION,
                    "assets": [
                        {
                            "name": wibo_mod._wibo_asset_name(),
                            "browser_download_url": (
                                "https://github.com/decompals/wibo/releases/download/v1/wibo"
                            ),
                        }
                    ],
                }
            ),
        )
        with pytest.raises(RuntimeError, match="missing SHA256 digest"):
            wibo_mod.download_wibo(tmp_path / "wibo")

    def test_untrusted_download_host_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A poisoned browser_download_url must not be fetched (SSRF guard)."""
        dest = tmp_path / "tools" / "wibo"
        payload = json.dumps(
            {
                "tag_name": wibo_mod._WIBO_VERSION,
                "assets": [
                    {
                        "name": "wibo-x86_64",
                        "browser_download_url": "https://evil.example/wibo",
                        "digest": f"sha256:{'ab' * 32}",
                    }
                ],
            }
        )
        fetched: list[str] = []

        def _fake_httpx_stream(_method: str, url: str, **kwargs: object) -> _FakeHTTPResponse:
            fetched.append(url)
            if url == _WIBO_API_URL:
                return _FakeHTTPResponse(payload)
            raise AssertionError(f"download must not run for {url!r}")

        monkeypatch.setattr(sys, "platform", "linux", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        _pin_wibo(monkeypatch, "ab" * 32)
        monkeypatch.setattr("httpx.stream", _fake_httpx_stream)

        with pytest.raises(RuntimeError, match="not a trusted GitHub https host"):
            download_wibo(dest)
        assert fetched == [_WIBO_API_URL]
        assert not dest.exists()

    def test_download_failure(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        def stream(_method: str, url: str, **kw: object) -> _FakeHTTPResponse:
            if "api.github.com" in url:
                return self._meta(
                    {
                        "tag_name": wibo_mod._WIBO_VERSION,
                        "assets": [
                            {
                                "name": wibo_mod._wibo_asset_name(),
                                "browser_download_url": (
                                    "https://github.com/decompals/wibo/releases/download/v1/wibo"
                                ),
                                "digest": "sha256:" + "ab" * 32,
                            }
                        ],
                    }
                )
            raise httpx.HTTPError("dl failed")

        monkeypatch.setattr(sys, "platform", "linux", raising=False)
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        _pin_wibo(monkeypatch, "ab" * 32)
        monkeypatch.setattr("httpx.stream", stream)
        with pytest.raises(RuntimeError, match="Failed to download wibo asset"):
            wibo_mod.download_wibo(tmp_path / "wibo")


class TestTrustedRedirects:
    def test_intermediate_redirects_are_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Each 3xx hop must release its response before the next GET."""
        hops = [
            "https://github.com/decompals/wibo/releases/download/v1/wibo",
            "https://objects.githubusercontent.com/github-production-release-asset/1/wibo",
        ]
        responses: list[_FakeHTTPResponse] = []

        def _fake_httpx_stream(_method: str, url: str, **kwargs: object) -> _FakeHTTPResponse:
            if url == hops[0]:
                r = _FakeHTTPResponse(b"", status_code=302)
                r.headers["location"] = hops[1]
                responses.append(r)
                return r
            r = _FakeHTTPResponse(b"binary", status_code=200)
            responses.append(r)
            return r

        monkeypatch.setattr("httpx.stream", _fake_httpx_stream)
        assert wibo_mod._download_with_trusted_redirects(hops[0], "wibo") == b"binary"
        assert [r.closed for r in responses] == [True, True]

    def test_metadata_off_host_redirect_is_not_fetched(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A redirect of the digest JSON must not leave api.github.com."""
        fetched: list[str] = []

        def _fake_httpx_stream(_method: str, url: str, **kwargs: object) -> _FakeHTTPResponse:
            fetched.append(url)
            assert kwargs.get("follow_redirects") is False
            r = _FakeHTTPResponse(b"", status_code=302)
            r.headers["location"] = "https://evil.example/latest"
            return r

        monkeypatch.setattr("httpx.stream", _fake_httpx_stream)
        with pytest.raises(RuntimeError, match="not https://api.github.com"):
            wibo_mod._read_release_metadata()
        assert fetched == [_WIBO_API_URL]

    def test_host_allowlist_folds_trailing_dot_and_case(self) -> None:
        """``fold_host``, not ``lower()``: ``api.github.com.`` is the same host."""
        assert (
            wibo_mod._trusted_wibo_metadata_url("https://api.github.com./repos/x")
            == "https://api.github.com./repos/x"
        )
        assert (
            wibo_mod._trusted_wibo_download_url("https://objects.githubusercontent.com./a")
            == "https://objects.githubusercontent.com./a"
        )
        with pytest.raises(RuntimeError, match="not https://api.github.com"):
            wibo_mod._trusted_wibo_metadata_url("https://api.github.com.evil.example/x")

    def test_metadata_same_host_redirect_is_followed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The tag URL is a same-host 302; that hop must still parse."""
        tag_url = "https://api.github.com/repos/decompals/wibo/releases/123"
        fetched: list[str] = []

        def _fake_httpx_stream(_method: str, url: str, **kwargs: object) -> _FakeHTTPResponse:
            fetched.append(url)
            if url == _WIBO_API_URL:
                r = _FakeHTTPResponse(b"", status_code=302)
                r.headers["location"] = tag_url
                return r
            return _FakeHTTPResponse('{"tag_name": "v1", "assets": []}')

        monkeypatch.setattr("httpx.stream", _fake_httpx_stream)
        data = wibo_mod._read_release_metadata()
        assert data["tag_name"] == "v1"
        assert fetched == [_WIBO_API_URL, tag_url]
