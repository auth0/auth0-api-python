import asyncio
import gc
import http.server
import json
import socket
import threading
import time
from typing import Any

import httpx
import pytest
from conftest import DISCOVERY_URL, JWKS_URL
from pytest_httpx import HTTPXMock

from auth0_api_python import ApiClient, ApiClientOptions
from auth0_api_python.cache import CacheAdapter
from auth0_api_python.token_utils import PRIVATE_JWK, generate_token
from auth0_api_python.utils import fetch_jwks, fetch_oidc_metadata, is_auth_server_outage

PUBLIC_RSA_JWK = {k: PRIVATE_JWK[k] for k in ["kty", "n", "e", "alg", "use", "kid"] if k in PRIVATE_JWK}
HERD = 25


# ===== Helpers =====

class LocalJsonServer:
    """Real HTTP/1.1 keep-alive server that counts requests and TCP connections."""

    def __init__(self, delay: float = 0.0):
        self.delay = delay
        self.requests = 0
        self.connections: set = set()
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                with outer._lock:
                    outer.requests += 1
                    outer.connections.add(self.client_address)
                time.sleep(outer.delay)
                body = json.dumps({"keys": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.handle_error = lambda *args: None
        self.url = f"http://127.0.0.1:{self._server.server_port}/jwks.json"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def local_server():
    server = LocalJsonServer()
    yield server
    server.close()


@pytest.fixture
def slow_local_server():
    server = LocalJsonServer(delay=1.0)
    yield server
    server.close()


class GatedFetch:
    """custom_fetch whose calls block until released, so tests can pile up concurrent callers."""

    def __init__(self, fail: bool = False):
        self.calls: list[str] = []
        self.fail = fail
        self.started = asyncio.Event()
        self.gate = asyncio.Event()

    async def __call__(self, url: str) -> Any:
        self.calls.append(url)
        self.started.set()
        await self.gate.wait()
        if self.fail:
            raise httpx.ConnectTimeout("simulated upstream timeout")
        return {"keys": [url]}


def make_client(custom_fetch=None, **options: Any) -> ApiClient:
    return ApiClient(ApiClientOptions(
        domain="auth0.local", audience="my-audience", custom_fetch=custom_fetch, **options
    ))


# ===== Single-flight: success =====

@pytest.mark.asyncio
async def test_concurrent_jwks_misses_trigger_single_fetch(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []})
    api_client = make_client()

    results = await asyncio.gather(*(api_client._fetch_jwks(JWKS_URL) for _ in range(HERD)))

    assert results == [{"keys": []}] * HERD
    assert len(httpx_mock.get_requests(url=JWKS_URL)) == 1


@pytest.mark.asyncio
async def test_concurrent_discovery_misses_trigger_single_fetch(httpx_mock: HTTPXMock):
    metadata = {"issuer": "https://auth0.local/", "jwks_uri": JWKS_URL}
    httpx_mock.add_response(method="GET", url=DISCOVERY_URL, json=metadata)
    api_client = make_client()

    results = await asyncio.gather(*(api_client._discover() for _ in range(HERD)))

    assert results == [metadata] * HERD
    assert len(httpx_mock.get_requests(url=DISCOVERY_URL)) == 1


@pytest.mark.asyncio
async def test_concurrent_verify_access_token_fetches_discovery_and_jwks_once(httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        method="GET", url=DISCOVERY_URL, json={"issuer": "https://auth0.local/", "jwks_uri": JWKS_URL}
    )
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": [PUBLIC_RSA_JWK]})
    token = await generate_token(domain="auth0.local", user_id="user_123", audience="my-audience")
    api_client = make_client()

    claims = await asyncio.gather(*(api_client.verify_access_token(access_token=token) for _ in range(HERD)))

    assert all(c["sub"] == "user_123" for c in claims)
    assert len(httpx_mock.get_requests(url=DISCOVERY_URL)) == 1
    assert len(httpx_mock.get_requests(url=JWKS_URL)) == 1


@pytest.mark.asyncio
async def test_expiry_after_warm_cache_triggers_one_refetch_for_next_herd():
    fetch = GatedFetch()
    fetch.gate.set()
    api_client = make_client(custom_fetch=fetch)

    await asyncio.gather(*(api_client._fetch_jwks(JWKS_URL) for _ in range(HERD)))
    await api_client._fetch_jwks(JWKS_URL)
    assert len(fetch.calls) == 1

    api_client._jwks_cache.clear()
    await asyncio.gather(*(api_client._fetch_jwks(JWKS_URL) for _ in range(HERD)))
    assert len(fetch.calls) == 2


@pytest.mark.asyncio
async def test_single_flight_applies_to_custom_fetch():
    fetch = GatedFetch()
    api_client = make_client(custom_fetch=fetch)

    callers = [asyncio.ensure_future(api_client._fetch_jwks(JWKS_URL)) for _ in range(HERD)]
    await fetch.started.wait()
    fetch.gate.set()
    results = await asyncio.gather(*callers)

    assert results == [{"keys": [JWKS_URL]}] * HERD
    assert len(fetch.calls) == 1
    assert api_client._http_client is None


@pytest.mark.asyncio
async def test_single_flight_with_custom_cache_adapter():
    class DictCache(CacheAdapter):
        def __init__(self):
            self.data: dict[str, Any] = {}

        def get(self, key: str) -> Any | None:
            return self.data.get(key)

        def set(self, key: str, value: Any, ttl_seconds: int | None = None) -> None:
            self.data[key] = value

        def delete(self, key: str) -> None:
            self.data.pop(key, None)

        def clear(self) -> None:
            self.data.clear()

    cache = DictCache()
    fetch = GatedFetch()
    fetch.gate.set()
    api_client = make_client(custom_fetch=fetch, cache_adapter=cache)

    await asyncio.gather(*(api_client._fetch_jwks(JWKS_URL) for _ in range(HERD)))

    assert len(fetch.calls) == 1
    assert cache.data[JWKS_URL] == {"keys": [JWKS_URL]}


@pytest.mark.asyncio
async def test_zero_ttl_coalesces_concurrent_calls_but_does_not_retain_results():
    fetch = GatedFetch()
    api_client = make_client(custom_fetch=fetch, cache_ttl_seconds=0)

    callers = [asyncio.ensure_future(api_client._fetch_jwks(JWKS_URL)) for _ in range(HERD)]
    await fetch.started.wait()
    fetch.gate.set()
    results = await asyncio.gather(*callers)
    assert results == [{"keys": [JWKS_URL]}] * HERD
    assert len(fetch.calls) == 1

    await asyncio.sleep(0.01)
    await api_client._fetch_jwks(JWKS_URL)
    assert len(fetch.calls) == 2


# ===== Single-flight: keys =====

@pytest.mark.asyncio
async def test_different_jwks_uris_are_fetched_concurrently_not_serialized():
    started: set = set()
    both_started = asyncio.Event()

    async def custom_fetch(url: str) -> dict:
        started.add(url)
        if len(started) == 2:
            both_started.set()
        await asyncio.wait_for(both_started.wait(), timeout=2)
        return {"keys": [url]}

    api_client = make_client(custom_fetch=custom_fetch)
    uri_a = "https://a.auth0.local/.well-known/jwks.json"
    uri_b = "https://b.auth0.local/.well-known/jwks.json"

    a, b = await asyncio.gather(api_client._fetch_jwks(uri_a), api_client._fetch_jwks(uri_b))

    assert a == {"keys": [uri_a]}
    assert b == {"keys": [uri_b]}


@pytest.mark.asyncio
async def test_discovery_is_single_flight_per_issuer_in_multi_domain_mode():
    calls: list[str] = []

    async def custom_fetch(url: str) -> dict:
        calls.append(url)
        await asyncio.sleep(0.05)
        return {"issuer": url}

    api_client = ApiClient(ApiClientOptions(
        domains=["a.example.com", "b.example.com"], audience="my-audience", custom_fetch=custom_fetch
    ))

    await asyncio.gather(
        *(api_client._discover(issuer="https://a.example.com") for _ in range(10)),
        *(api_client._discover(issuer="https://b.example.com") for _ in range(10)),
    )

    assert sorted(calls) == [
        "https://a.example.com/.well-known/openid-configuration",
        "https://b.example.com/.well-known/openid-configuration",
    ]


@pytest.mark.asyncio
async def test_discovery_and_jwks_with_the_same_cache_key_are_not_coalesced():
    shared_key = "https://x.example.com"

    async def custom_fetch(url: str) -> dict:
        await asyncio.sleep(0.05)
        return {"url": url}

    api_client = make_client(custom_fetch=custom_fetch)

    discovery, jwks = await asyncio.gather(
        api_client._discover(issuer=shared_key),
        api_client._fetch_jwks(shared_key),
    )

    assert discovery == {"url": "https://x.example.com/.well-known/openid-configuration"}
    assert jwks == {"url": shared_key}


# ===== Single-flight: failure =====

@pytest.mark.asyncio
async def test_failed_fetch_is_shared_by_all_waiters_and_not_cached():
    fetch = GatedFetch(fail=True)
    api_client = make_client(custom_fetch=fetch)

    callers = [asyncio.ensure_future(api_client._fetch_jwks(JWKS_URL)) for _ in range(HERD)]
    await fetch.started.wait()
    fetch.gate.set()
    results = await asyncio.gather(*callers, return_exceptions=True)

    assert len(fetch.calls) == 1
    assert all(isinstance(r, httpx.ConnectTimeout) for r in results)
    assert len({id(r) for r in results}) == 1
    assert api_client._inflight == {}

    fetch.fail = False
    assert await api_client._fetch_jwks(JWKS_URL) == {"keys": [JWKS_URL]}
    assert len(fetch.calls) == 2


@pytest.mark.asyncio
async def test_failure_with_default_client_is_shared_and_next_call_retries(httpx_mock: HTTPXMock):
    httpx_mock.add_exception(httpx.ConnectTimeout("boom"), url=JWKS_URL)
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []})
    api_client = make_client()

    results = await asyncio.gather(
        *(api_client._fetch_jwks(JWKS_URL) for _ in range(HERD)), return_exceptions=True
    )
    assert all(isinstance(r, httpx.ConnectTimeout) for r in results)
    assert len(httpx_mock.get_requests(url=JWKS_URL)) == 1

    assert await api_client._fetch_jwks(JWKS_URL) == {"keys": []}


@pytest.mark.asyncio
async def test_hung_custom_fetch_is_released_after_timeout_and_the_next_caller_refetches():
    calls: list[str] = []

    async def custom_fetch(url: str) -> dict:
        calls.append(url)
        if len(calls) == 1:
            await asyncio.sleep(3600)
        return {"keys": [url]}

    api_client = make_client(custom_fetch=custom_fetch, timeout=0.2)

    started = time.monotonic()
    results = await asyncio.wait_for(
        asyncio.gather(*(api_client._fetch_jwks(JWKS_URL) for _ in range(5)), return_exceptions=True),
        timeout=5,
    )

    assert time.monotonic() - started < 3
    assert all(isinstance(r, asyncio.TimeoutError) for r in results)
    assert len(calls) == 1
    assert api_client._inflight == {}
    assert await api_client._fetch_jwks(JWKS_URL) == {"keys": [JWKS_URL]}
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_custom_fetch_timeout_is_reported_as_an_auth_server_outage():
    async def custom_fetch(url: str) -> dict:
        await asyncio.sleep(3600)

    api_client = make_client(custom_fetch=custom_fetch, timeout=0.2)

    started = time.monotonic()
    with pytest.raises(asyncio.TimeoutError) as caught:
        await asyncio.wait_for(api_client._fetch_jwks(JWKS_URL), timeout=5)

    assert time.monotonic() - started < 3
    assert is_auth_server_outage(caught.value)


# ===== Single-flight: cancellation and cleanup =====

@pytest.mark.asyncio
@pytest.mark.parametrize("cancelled_index", [0, 3], ids=["first-caller", "later-caller"])
async def test_cancelling_one_caller_does_not_fail_the_others(cancelled_index):
    fetch = GatedFetch()
    api_client = make_client(custom_fetch=fetch)

    callers = [asyncio.ensure_future(api_client._fetch_jwks(JWKS_URL)) for _ in range(6)]
    await fetch.started.wait()
    callers[cancelled_index].cancel()
    fetch.gate.set()
    results = await asyncio.gather(*callers, return_exceptions=True)

    assert isinstance(results[cancelled_index], asyncio.CancelledError)
    others = [r for i, r in enumerate(results) if i != cancelled_index]
    assert others == [{"keys": [JWKS_URL]}] * 5
    assert len(fetch.calls) == 1


@pytest.mark.asyncio
async def test_all_callers_cancelled_leaves_no_unretrieved_exception_and_no_inflight_entry():
    fetch = GatedFetch(fail=True)
    api_client = make_client(custom_fetch=fetch)
    loop = asyncio.get_running_loop()
    unhandled: list = []
    loop.set_exception_handler(lambda _loop, context: unhandled.append(context))

    callers = [asyncio.ensure_future(api_client._fetch_jwks(JWKS_URL)) for _ in range(5)]
    await fetch.started.wait()
    for caller in callers:
        caller.cancel()
    await asyncio.gather(*callers, return_exceptions=True)
    fetch.gate.set()
    for _ in range(5):
        await asyncio.sleep(0)
    gc.collect()

    assert api_client._inflight == {}
    assert unhandled == []


@pytest.mark.asyncio
async def test_inflight_map_is_empty_after_success(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []})
    api_client = make_client()

    await asyncio.gather(*(api_client._fetch_jwks(JWKS_URL) for _ in range(5)))

    assert api_client._inflight == {}


def test_flight_started_on_another_event_loop_is_not_joined(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []})
    api_client = make_client()
    foreign_loop = asyncio.new_event_loop()
    try:
        api_client._inflight[("jwks", JWKS_URL)] = foreign_loop.create_future()

        result = asyncio.run(asyncio.wait_for(api_client._fetch_jwks(JWKS_URL), timeout=2))
    finally:
        foreign_loop.close()

    assert result == {"keys": []}


# ===== Shared HTTP client =====

@pytest.mark.asyncio
async def test_default_client_is_reused_across_fetches(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []}, is_reusable=True)
    httpx_mock.add_response(method="GET", url=DISCOVERY_URL, json={"issuer": "x"}, is_reusable=True)
    api_client = make_client()

    await api_client._fetch_jwks(JWKS_URL)
    first = api_client._http_client
    api_client._jwks_cache.clear()
    await api_client._fetch_jwks(JWKS_URL)
    await api_client._discover()

    assert first is not None
    assert api_client._http_client is first


@pytest.mark.asyncio
async def test_default_client_sends_telemetry_headers_on_discovery_and_jwks(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []})
    httpx_mock.add_response(method="GET", url=DISCOVERY_URL, json={"issuer": "x"})
    api_client = make_client()

    await api_client._fetch_jwks(JWKS_URL)
    await api_client._discover()

    requests = httpx_mock.get_requests()
    assert len(requests) == 2
    expected = api_client._telemetry_headers["Auth0-Client"]
    assert expected
    assert all(request.headers["Auth0-Client"] == expected for request in requests)
    await api_client.aclose()


@pytest.mark.asyncio
async def test_sequential_refetches_reuse_one_tcp_connection(local_server):
    api_client = make_client()

    for _ in range(5):
        api_client._jwks_cache.clear()
        assert await api_client._fetch_jwks(local_server.url) == {"keys": []}

    assert local_server.requests == 5
    assert len(local_server.connections) == 1
    await api_client.aclose()


@pytest.mark.asyncio
async def test_cold_herd_makes_one_request_to_a_real_server(local_server):
    api_client = make_client()

    await asyncio.gather(*(api_client._fetch_jwks(local_server.url) for _ in range(HERD)))

    assert local_server.requests == 1
    await api_client.aclose()


@pytest.mark.asyncio
async def test_default_client_honors_proxy_environment_variables(monkeypatch):
    seen: list[str] = []
    proxy_errors: list[OSError] = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    def fake_proxy():
        try:
            connection, _ = listener.accept()
            with connection:
                seen.append(connection.recv(4096).decode("latin-1").split("\r\n")[0])
                connection.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        except OSError as error:
            proxy_errors.append(error)

    thread = threading.Thread(target=fake_proxy, daemon=True)
    thread.start()
    for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{listener.getsockname()[1]}")
    api_client = make_client()

    with pytest.raises(httpx.TransportError):
        await api_client._fetch_jwks("https://tenant.example.invalid/jwks.json")

    thread.join(timeout=5)
    listener.close()
    assert seen, f"the fake proxy received no request, errors: {proxy_errors}"
    assert seen[0].startswith("CONNECT tenant.example.invalid:443")
    await api_client.aclose()


@pytest.mark.asyncio
async def test_client_timeout_defaults_to_options_default():
    api_client = make_client()
    assert api_client._get_http_client().timeout == httpx.Timeout(10.0)
    await api_client.aclose()


@pytest.mark.asyncio
async def test_client_timeout_follows_options_timeout():
    api_client = make_client(timeout=7.5)
    assert api_client._get_http_client().timeout == httpx.Timeout(7.5)
    await api_client.aclose()


@pytest.mark.asyncio
async def test_timeout_is_enforced_on_jwks_fetch(slow_local_server):
    api_client = make_client(timeout=0.25)

    with pytest.raises(httpx.ReadTimeout):
        await api_client._fetch_jwks(slow_local_server.url)

    assert api_client._inflight == {}
    await api_client.aclose()


@pytest.mark.asyncio
async def test_timeout_failure_is_shared_by_concurrent_callers(slow_local_server):
    api_client = make_client(timeout=0.25)

    results = await asyncio.gather(
        *(api_client._fetch_jwks(slow_local_server.url) for _ in range(10)), return_exceptions=True
    )

    assert all(isinstance(r, httpx.ReadTimeout) for r in results)
    assert slow_local_server.requests == 1
    await api_client.aclose()


@pytest.mark.asyncio
async def test_slowly_trickling_response_is_cut_off_after_the_overall_deadline():
    requests: list[float] = []

    class TrickleHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            requests.append(time.monotonic())
            slow = len(requests) == 1
            body = b'{"keys": []}' + b" " * 200
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            for index in range(len(body)):
                try:
                    self.wfile.write(body[index:index + 1])
                    self.wfile.flush()
                except OSError:
                    return
                if slow:
                    time.sleep(0.1)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrickleHandler)
    server.daemon_threads = True
    server.handle_error = lambda *args: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/jwks.json"
    # Each read arrives within the 0.25 second httpx timeout, so only the overall deadline of
    # 3 x timeout (0.75 seconds) can end the first response.
    api_client = make_client(timeout=0.25)

    try:
        started = time.monotonic()
        results = await asyncio.wait_for(
            asyncio.gather(*(api_client._fetch_jwks(url) for _ in range(5)), return_exceptions=True),
            timeout=5,
        )

        assert time.monotonic() - started < 3
        assert all(isinstance(r, asyncio.TimeoutError) for r in results)
        assert len(requests) == 1
        assert api_client._inflight == {}
        assert await api_client._fetch_jwks(url) == {"keys": []}
        assert len(requests) == 2
    finally:
        server.shutdown()
        server.server_close()
        await api_client.aclose()


def test_same_api_client_works_across_separate_event_loops(local_server):
    api_client = make_client()

    async def fetch_once():
        api_client._jwks_cache.clear()
        result = await api_client._fetch_jwks(local_server.url)
        return result, api_client._http_client

    first_result, first_client = asyncio.run(fetch_once())
    second_result, second_client = asyncio.run(fetch_once())

    assert first_result == second_result == {"keys": []}
    assert second_client is not first_client
    assert local_server.requests == 2


# ===== aclose =====

@pytest.mark.asyncio
async def test_aclose_closes_client_and_next_fetch_creates_a_new_one(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []}, is_reusable=True)
    api_client = make_client()
    await api_client._fetch_jwks(JWKS_URL)
    client = api_client._http_client

    await api_client.aclose()

    assert client.is_closed
    assert api_client._http_client is None

    api_client._jwks_cache.clear()
    await api_client._fetch_jwks(JWKS_URL)
    assert api_client._http_client is not client
    assert not api_client._http_client.is_closed


@pytest.mark.asyncio
async def test_aclose_is_idempotent_and_safe_before_any_fetch():
    api_client = make_client()

    await api_client.aclose()
    await api_client.aclose()

    assert api_client._http_client is None


@pytest.mark.asyncio
async def test_aclose_with_custom_fetch_is_a_no_op():
    fetch = GatedFetch()
    fetch.gate.set()
    api_client = make_client(custom_fetch=fetch)
    await api_client._fetch_jwks(JWKS_URL)

    await api_client.aclose()

    assert api_client._http_client is None


def test_aclose_from_a_different_event_loop_drops_the_client_without_error(local_server):
    api_client = make_client()

    async def fetch():
        await api_client._fetch_jwks(local_server.url)

    asyncio.run(fetch())
    assert api_client._http_client is not None

    asyncio.run(api_client.aclose())

    assert api_client._http_client is None


@pytest.mark.asyncio
async def test_aclose_does_not_affect_other_api_clients(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []}, is_reusable=True)
    first, second = make_client(), make_client()
    await first._fetch_jwks(JWKS_URL)
    await second._fetch_jwks(JWKS_URL)

    await first.aclose()

    second._jwks_cache.clear()
    assert await second._fetch_jwks(JWKS_URL) == {"keys": []}
    assert not second._http_client.is_closed


# ===== utils: optional client argument =====

@pytest.mark.asyncio
async def test_fetch_jwks_uses_given_client_and_leaves_it_open(httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        method="GET", url=JWKS_URL, json={"keys": []}, headers={"Cache-Control": "max-age=120"}
    )
    client = httpx.AsyncClient()

    data, max_age = await fetch_jwks(JWKS_URL, client=client)

    assert (data, max_age) == ({"keys": []}, 120)
    assert not client.is_closed
    await client.aclose()


@pytest.mark.asyncio
async def test_fetch_oidc_metadata_uses_given_client_and_leaves_it_open(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=DISCOVERY_URL, json={"issuer": "x"})
    client = httpx.AsyncClient()

    data, max_age = await fetch_oidc_metadata("auth0.local", client=client)

    assert (data, max_age) == ({"issuer": "x"}, None)
    assert not client.is_closed
    await client.aclose()


@pytest.mark.asyncio
async def test_fetch_helpers_propagate_http_errors_from_given_client(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, status_code=503)
    client = httpx.AsyncClient()

    with pytest.raises(httpx.HTTPStatusError):
        await fetch_jwks(JWKS_URL, client=client)

    assert not client.is_closed
    await client.aclose()


@pytest.mark.asyncio
async def test_custom_fetch_takes_precedence_over_given_client():
    def unexpected_request(request: httpx.Request) -> httpx.Response:
        raise AssertionError("client must not be used when custom_fetch is set")

    async def custom_fetch(url: str) -> dict:
        return {"keys": ["from-custom"]}

    client = httpx.AsyncClient(transport=httpx.MockTransport(unexpected_request))

    assert await fetch_jwks(JWKS_URL, custom_fetch=custom_fetch, client=client) == ({"keys": ["from-custom"]}, None)
    assert await fetch_oidc_metadata("auth0.local", custom_fetch=custom_fetch, client=client) == (
        {"keys": ["from-custom"]},
        None,
    )
    await client.aclose()


@pytest.mark.asyncio
async def test_fetch_helpers_without_client_still_work_as_before(httpx_mock: HTTPXMock):
    httpx_mock.add_response(method="GET", url=JWKS_URL, json={"keys": []})

    assert await fetch_jwks(JWKS_URL) == ({"keys": []}, None)
