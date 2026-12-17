# Caching

The SDK caches OIDC discovery metadata and JWKS (JSON Web Key Sets) to avoid redundant network calls on every token verification. In MCD mode, each issuer domain gets its own cache entries.

## Default Behavior

By default, the SDK uses an in-memory LRU cache with:

- **TTL**: 600 seconds (10 minutes), or the server's `Cache-Control: max-age` value - whichever is lower
- **Max entries**: 100 per cache (discovery and JWKS caches are separate)
- **Eviction**: Least Recently Used (LRU) when max entries is reached

No configuration is needed for the default cache. It works well for single-server deployments.

## Configuration

### TTL and Max Entries

```python
from auth0_api_python import ApiClient, ApiClientOptions

api_client = ApiClient(ApiClientOptions(
    domains=["tenant.auth0.com", "auth.example.com"],
    audience="https://api.example.com",
    cache_ttl_seconds=300,   # 5 minutes max TTL
    cache_max_entries=50     # 50 entries per cache
))
```

The effective TTL for each entry is `min(server_max_age, cache_ttl_seconds)`. Auth0 typically sends `Cache-Control: max-age=15` for discovery metadata, so the effective TTL will be 15 seconds even if you configure a higher value.

### Custom Cache Adapter

For distributed deployments (multiple servers, containers), use a shared cache backend by implementing `CacheAdapter`:

```python
import json
from typing import Any
from auth0_api_python import ApiClient, ApiClientOptions, CacheAdapter

class RedisCache(CacheAdapter):
    def __init__(self, redis_client):
        self.redis = redis_client

    def get(self, key: str) -> Any | None:
        value = self.redis.get(key)
        return json.loads(value) if value else None

    def set(self, key: str, value: Any, ttl_seconds: int | None = None) -> None:
        serialized = json.dumps(value)
        if ttl_seconds:
            self.redis.set(key, serialized, ex=ttl_seconds)
        else:
            self.redis.set(key, serialized)

    def delete(self, key: str) -> None:
        self.redis.delete(key)

    def clear(self) -> None:
        # Be careful: this clears the entire Redis database
        self.redis.flushdb()

# Usage
import redis
redis_client = redis.Redis(host="localhost", port=6379, db=0)

api_client = ApiClient(ApiClientOptions(
    domains=["tenant.auth0.com", "auth.example.com"],
    audience="https://api.example.com",
    cache_adapter=RedisCache(redis_client)
))
```

When a custom adapter is provided, both the discovery cache and JWKS cache use the same adapter instance. Cache keys are inherently distinct — discovery keys are normalized issuer URLs (e.g., `https://tenant.auth0.com/`) and JWKS keys are `jwks_uri` values (e.g., `https://tenant.auth0.com/.well-known/jwks.json`).

**Note:** Because both caches share one adapter, entries share the same LRU eviction pool. A JWKS entry could evict a discovery entry (or vice versa) under memory pressure. Set `cache_max_entries` accordingly — recommended: `number_of_issuers × 2`. With the default `InMemoryCache`, discovery and JWKS caches are separate and each gets its own `max_entries` budget.

## Concurrent Cache Misses

When an entry is missing or has expired, concurrent verifications for the same issuer share a single network fetch instead of each sending their own:

- One request goes out per cache key (the issuer for discovery, the `jwks_uri` for JWKS). Callers that arrive while it is in flight wait for it and use its result. Different keys are fetched in parallel.
- If the fetch fails, every waiting caller gets that same error. Failures are not cached, so the next verification after the failure starts a new fetch.
- A caller that is cancelled (for example, a request that times out) stops waiting. The fetch continues for the other callers.
- This also applies when you provide `custom_fetch`: it is called once for the callers waiting on the same key. It runs in the context of the first caller, so any `contextvars` it reads (such as a request id, tenant or tracing span) belong to that caller and not to the others waiting on the same fetch. The call is cancelled if it runs longer than the `timeout` option (default: 10 seconds). Callers waiting on it then get a timeout, which is reported as `AuthServerUnavailableError`, and the next verification starts a new call. Until that deadline passes, other callers for the same key keep waiting on the same call. `timeout` must be a positive, finite number of seconds. `ApiClient` raises `ConfigurationError` for `None`, a bool, zero, a negative number, `NaN` or infinity, so a `custom_fetch` call always has a deadline.
- With `cache_ttl_seconds=0` nothing is kept after the fetch finishes, but callers that overlap in time still share one fetch.

This coordination exists within one `ApiClient` instance only. Concurrent misses in separate processes or separate `ApiClient` instances are not coordinated, so each can send its own request. A shared `cache_adapter` is read before fetching, so it helps once one of them has stored the entry.

## HTTP Client

Discovery and JWKS requests made by the default HTTP client go through one `httpx` client per `ApiClient`, which is created once and reused. `httpx` closes idle connections after about 5 seconds, so a refetch minutes later usually opens a new connection. The main benefits are one request per burst of cache misses and a configurable timeout. The client uses the `timeout` option (default: 10 seconds). These requests used the `httpx` default of 5 seconds before, so a tenant that cannot be reached can now take up to `timeout` to fail instead of about 5 seconds, and every caller waiting on the shared fetch waits that long. Lower `timeout` if you need a faster failure. `httpx` applies `timeout` to each connect and each read, not to the whole request, so a response that arrives one slow chunk at a time is cut off after 3 x `timeout` in total. It is created on first use and is not created when you provide `custom_fetch`.

Create the `ApiClient` once and reuse it. To release pooled connections on shutdown, call `aclose()`:

```python
await api_client.aclose()
```

`aclose()` is optional and idempotent, and the client can still be used afterwards (a new HTTP client is created on the next fetch). If the same `ApiClient` is later used from a different `asyncio` event loop, for example with a separate `asyncio.run()` per call, it creates a new HTTP client for that loop. Call `aclose()` from the loop the client was used on. From another loop the client is dropped without being closed. It is then released when Python garbage-collects it, and running with `python -X dev` shows a `ResourceWarning` for each one. If your framework is synchronous and calls `asyncio.run()` for every request, keep one event loop for the life of the `ApiClient` or provide a `custom_fetch`.

## Tuning Recommendations

### TTL

- **Development**: Use a short TTL (e.g., `cache_ttl_seconds=10`) to pick up configuration changes quickly
- **Production**: The default (600 seconds) is a reasonable upper bound. Auth0's `Cache-Control: max-age` headers will typically set a lower effective TTL

### Max Entries

Each issuer domain consumes **2 cache entries** (one for discovery metadata, one for JWKS). Size the cache based on the number of distinct issuers you expect:

- **Static list with 3 domains**: `cache_max_entries=10` is more than enough
- **Dynamic resolver with many issuers**: Set to `(expected_issuers * 2) + buffer`

When the cache is full, the least recently used entry is evicted. A cache miss triggers a network fetch on the next verification for that issuer.

**Rule of thumb:** Set `cache_max_entries` to cover the number of distinct issuers a single process is expected to use during the TTL window, with some headroom.

## CacheAdapter API

| Method | Signature | Description |
|---|---|---|
| `get` | `(key: str) -> Any \| None` | Return cached value or `None` if not found / expired |
| `set` | `(key: str, value: Any, ttl_seconds: int \| None) -> None` | Store value with optional TTL |
| `delete` | `(key: str) -> None` | Remove a single entry |
| `clear` | `() -> None` | Remove all entries |

All methods are synchronous. The `value` passed to `set` is a dictionary (parsed JSON from Auth0's OIDC and JWKS endpoints).
