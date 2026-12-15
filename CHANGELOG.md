# Changelog

## 9.6.2 (2026-12-15)

* `meteorjson` writes `NaN` and `Infinity` as JSON `null`, so a non-finite float would be stored as `null`. `MeteorjsonSerializer` raises `SerializationError` for those values before the request is sent. A JSON `null` stays `null`. `JsonSerializer` is unchanged and still writes the `NaN` token, which Elasticsearch rejects. ([#331](https://github.com/elastic/elastic-transport-python/pull/331))

## 9.6.1 (2026-12-15)

* Removed `OrjsonSerializer` and the `orjson` develop extra. orjson has no upstream fix (CVE-2026-111182, CVE-2026-111186, CVE-2026-111189, CVE-2026-120505, CVE-2026-120506). `JsonSerializer` stays the default. ([#330](https://github.com/elastic/elastic-transport-python/pull/330))
* Added optional `MeteorjsonSerializer` for large JSON when `meteorjson` is installed. ([#330](https://github.com/elastic/elastic-transport-python/pull/330))

## 9.6.0 (2026-12-07)

* Default `NodeConfig.request_timeout` to `None` (no read timeout, 10 second connect timeout) ([#323](https://github.com/elastic/elastic-transport-python/pull/323))
* Add `NodeConfig.http_compress_level` to configure gzip compression level (0-9) ([#320](https://github.com/elastic/elastic-transport-python/pull/320))

## 9.4.3 (2026-11-11)

* `ssl_assert_fingerprint` on `Urllib3HttpNode`, `RequestsHttpNode`, and `AiohttpHttpNode` pins the matching certificate as the only trust anchor ([#313](https://github.com/elastic/elastic-transport-python/pull/313)). Signature and expiry are now checked, so a pinned expired or untrusted-chain certificate that used to connect now raises `TlsError`. Hostname checks stay off unless `ssl_assert_hostname` is `True` or a hostname, and that option can be combined with the fingerprint (`AiohttpHttpNode` accepts only `True` or `False`). `verify_certs=False`, `ca_certs` and `ssl_context` raise `ValueError`; use `client_cert`, `client_key` and `ssl_version` instead. The pin is taken on the first request and kept: pin the CA Elasticsearch prints at startup, or restart when a pinned leaf rotates. The requests node dials the probe through the same http:// proxy as the request; an https:// proxy raises `TlsError`. `HttpxHttpNode` still refuses pinning.
* Accept `ssl.TLSVersion` for `ssl_version` when OpenSSL 4 drops the `PROTOCOL_TLSv*` constants ([#308](https://github.com/elastic/elastic-transport-python/pull/308))

## 9.4.2 (2026-06-16)

* Escape percent characters in logging output ([#284](https://github.com/elastic/elastic-transport-python/pull/284)) (#286)

## 9.4.1 (2026-05-25)

* Optional backoff delays between retries ([#279](https://github.com/elastic/elastic-transport-python/pull/279))

## 9.4.0 (2026-05-05)

* Add support for an httpx synchronous node ([#262](https://github.com/elastic/elastic-transport-python/pull/262))


## 9.2.1 (2025-12-23)

* Use `path_prefix` to compute the base URL in the httpx node class ([#243](https://github.com/elastic/elastic-transport-python/pull/243))

## 9.2.0 (2025-10-17)

* Support Trio when using the httpx async client ([#263](https://github.com/elastic/elastic-transport-python/pull/263))
* Add Python 3.14 to CI builds, and remove 3.8 and 3.9 ([#264](https://github.com/elastic/elastic-transport-python/pull/264))

## 9.1.0 (2025-07-24)

* Update OpenTelemetry conventions ([#245](https://github.com/elastic/elastic-transport-python/pull/245))

## 8.19.0 (2026-07-06)

* Escape percent characters in logging output ([#284](https://github.com/elastic/elastic-transport-python/pull/284)) (#294)

## 8.17.1 (2025-03-12)

* Ensure compatibility with httpx v0.28.0+ ([#222](https://github.com/elastic/elastic-transport-python/pull/222), contributed by Arch Linux maintainer @carlsmedstad)
* Add missing NOTICE file ([#229](https://github.com/elastic/elastic-transport-python/pull/229), reported by Debian Maintainer @schoekek)

## 8.17.0 (2025-01-07)

* Fix use of SSLContext with sniffing ([#199](https://github.com/elastic/elastic-transport-python/pull/199))
* Fix enabled_cleanup_closed warning ([#202](https://github.com/elastic/elastic-transport-python/pull/202))
* Remove unneeded install requirement ([#196](https://github.com/elastic/elastic-transport-python/pull/196))
* Fix aiohttp call type: ignore differently ([#190](https://github.com/elastic/elastic-transport-python/pull/190))

## 8.15.1 (2024-10-09)

* Add explicit Python 3.13 support ([#189](https://github.com/elastic/elastic-transport-python/pull/189))

## 8.15.0 (2024-08-09)

* Removed call to `raise_for_status()` when using `HttpxAsyncHttpNode` to prevent exceptions being raised for 404 responses ([#182](https://github.com/elastic/elastic-transport-python/pull/182))
* Documented response classes ([#175](https://github.com/elastic/elastic-transport-python/pull/175))
* Dropped support for Python 3.7 ([#179](https://github.com/elastic/elastic-transport-python/pull/179))

## 8.13.1 (2024-04-28)

- Fixed requests 2.32 compatibility (#164)
- Fixed TypeError when two nodes are declared dead at the same time (#115, contributed by @floxay)
- Added `TransportApiResponse` (#160, #161, contributed by @JessicaGarson)

## 8.13.0

- Added support for the HTTPX client with asyncio (#137, contributed by @b4sus)
- Added optional orjson serializer support (#152)

## 8.12.0

- Fix basic auth built from percent-encoded URLs (#143)

## 8.11.0

- Always set default HTTPS port to 443 (#127)
- Drop support for Python 3.6 (#109)
- Include tests in sdist (#122, contributed by @parona-source)
- Fix `__iter__` return type to Iterator (#129, contributed by @altescy)

## 8.10.0

- Support urllib3 2.x in addition to urllib3 1.26.x ([#121](https://github.com/elastic/elastic-transport-python/pull/121))
- Add 409 to `NOT_DEAD_NODE_HTTP_STATUSES` ([#120](https://github.com/elastic/elastic-transport-python/pull/120))

## 8.4.1

- Fixed an issue where a large number of consecutive failures to connect to a node would raise an `OverflowError`.
- Fixed an issue to ensure that `ApiResponse` can be pickled.

## 8.4.0

### Added

- Added method for clients to use default ports for URL scheme.

## 8.1.2

### Fixed

- Fixed issue when connecting to an IP address with HTTPS enabled would result in a `ValueError` for a mismatch between `check_hostname` and `server_hostname`.

## 8.1.1

### Fixed

- Fixed `JsonSerializer` to return `None` if a response using `Content-Type: application/json` is empty instead of raising an error.

## 8.1.0

### Fixed

- Fixed `Urllib3HttpNode` and `RequestsHttpNode` to never require a valid certificate chain when using `ssl_assert_fingerprint`. Instead the internal HTTP client libraries will explicitly disable verifying the certificate chain and instead rely only on the certificate fingerprint for verification.

## 8.0.1

### Fixed

- Fixed `AiohttpHttpNode` to close TLS connections that aren't properly shutdown by the server instead of leaking them
- Fixed `Urllib3HttpNode` to respect `path_prefix` setting in `NodeConfig`

## 8.0.0

### Added

- Added support for asyncio with `AsyncTransport` and `AiohttpHttpNode`
- Added `JsonSerializer`, `NdjsonSerializer`
- Added `connections_per_node` parameter to `RequestsHttpNode`
- Added support for `ssl_assert_fingerprint` to `RequestsHttpNode`
- Added **experimental** support for pinning non-leaf certificates
  via `ssl_assert_fingerprint` when using CPython 3.10+
- Added support for node discovery via "sniffing" using the
  `sniff_callback` transport parameter
- Added ability to specify `ssl_version` via `ssl.TLSVersion` enum
  instead of `ssl.PROTOCOL_TLSvX` for Python 3.7+
- Added `elastic_transport.client_utils` module to help writing API clients
- Added `elastic_transport.debug_logging` method to enable all logging for debugging purposes
- Added option to set `requests.Session.auth` within `RequestsHttpNode` via `NodeConfig._extras['requests.session.auth']`

### Changed

- Changed `*Connection` classes to use `*Node` terminology
- Changed `connection_class` to `node_class`
- Changed `ConnectionPool` to `NodePool`
- Changed `ConnectionSelector` to `NodeSelector`
- Changed `NodeSelector(randomize_hosts)` parameter to `randomize_nodes`
- Changed `NodeSelector.get_connection()` method to `get()`
- Changed `elastic_transport.connection` logger name to `elastic_transport.node`
- Changed `Urllib3HttpNode(connections_per_host)` parameter to `connections_per_node`
- Changed return type of `BaseNode.perform_request()` to `NamedTuple(meta=ApiResponseMeta, body=bytes)`
- Changed return type of `Transport.perform_request()` to `NamedTuple(meta=ApiResponseMeta, body=Any)`
- Changed name of `Deserializer` into `SerializersCollection`
- Changed `ssl_version` to denote the minimum TLS version instead of the only TLS version
- Changed the base class for `ApiError` to be `Exception` instead of `TransportError`.
  `TransportError` is now only for errors that occur at the transport layer.
- Changed `Urllib3HttpNode` to block on new connections when the internal connection pool is exhausted

### Removed

- Removed support for Python 2.7
- Removed `DummyConnectionPool` and `EmptyConnectionPool` in favor of `NodePool`.

### Fixed

- Fixed a work-around with `AiohttpHttpNode` where `method="HEAD"` requests wouldn't mark the internal connection as reusable. This work-around is no longer needed when `aiohttp>=3.7.0` is installed.
- Fixed logic for splitting `aiohttp.__version__` when determining if `HEAD` bug is fixed.

## 7.15.0 (2021-09-20)

Release created to be compatible with 7.15 clients

## 7.14.0 (2021-08-02)

Release created to be compatible with 7.14 clients

## 7.13.0 (2021-05-24)

Release created to be compatible with 7.13 clients

## 7.12.0 (2021-03-22)

Release created to be compatible with 7.12 clients

## 7.11.0 (2021-02-10)

### Added

- Added the `X-Elastic-Client-Meta` HTTP header ([PR #4](https://github.com/elastic/elastic-transport-python/pull/4))
- Added HTTP response headers to `Response` and `TransportError`
  ([PR #5](https://github.com/elastic/elastic-transport-python/pull/5))
- Added the `QueryParams` data structure for representing
  an ordered sequence of key-value pairs for the URL query
  ([PR #6](https://github.com/elastic/elastic-transport-python/pull/6))

### Changed

- Changed `Connection.perform_request()` to take `target` instead of
  `path` and `params`. Instead `path` and `params` are created within
  `Transport.perform_request()` ([PR #6](https://github.com/elastic/elastic-transport-python/pull/6))

## 0.1.0b0 (2020-10-21)

- Initial beta release of `elastic-transport-python`
