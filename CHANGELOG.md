# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Closing a streamed response body while another thread is reading it wakes the reader with `SocketException` "Socket closed", and the socket is released only once the reader has left it. The reader used to go on polling the old descriptor number and could take the bytes of the next connection opened. Over https the OpenSSL connection was also freed while the reader was using it. Aborting a WebSocket had the same problem.
- A `POST` or `PATCH` is no longer sent a second time when a reused connection closes before any response byte. A server that read the request, acted on it and died before answering leaves the same trace as one that never read it, so only idempotent methods (RFC 9110 §9.2.2) are retried on a fresh connection now. A `POST` gets the `EOFException` or `SocketException` instead.

## [0.1.13] - 2026-12-06

### Changed

- jolt-crypto is bumped to 0.6.0, which fixes deflate and uncompress throwing `EOFException` on about one zlib input in 65536.

## [0.1.12] - 2026-12-02

Moves to jolt-crypto 0.5.0, which requires OpenSSL 3.

jolt.http.tls now loads OpenSSL from the same candidates as jolt-crypto. Before, it could pick a 1.1 libssl or Apple's /usr/lib/libcrypto.dylib stub alongside crypto's OpenSSL 3. It also gains the Windows names it was missing.

Test deps: jolt-lang/multipart 0.1.3, babashka http-client 0.4.26.

## [0.1.11] - 2026-11-27

WebSocket text messages no longer lose a UTF-8 character split across continuation frames (#51).

## [0.1.10] - 2026-11-23

### Added

- `jolt.http.sse` for server-sent events over `:as :stream`: a text/event-stream parser following the WHATWG rules, a blocking reader loop, and `subscribe!`, which opens a stream on a future and returns a handle whose close aborts the read. Reconnection is left to the caller.

## [0.1.9] - 2026-11-11

Rename jolt.http.tls/chunk so loading TLS no longer warns; java.security.KeyStore is a real PKCS12 key store.

## [0.1.8] - 2026-11-11

### Fixed

- `jolt.http.tls/chunk` is renamed `chunk-size`, so loading TLS no longer prints a warning about shadowing `clojure.core/chunk`. (#46)

## [0.1.7] - 2026-11-08

### Added

- `jolt.http-client` takes `babashka.http-client` request options: `:multipart` with string, File, byte array and InputStream parts, `:form-params` on any method but GET and HEAD, `:basic-auth` as `{:user :pass}`, keyword header names, `:throw`, `:as :bytes`, and `:async` with `:async-then` and `:async-catch`. `patch` is added too.

### Changed

- `:query-params` is appended to the URL's own query instead of replacing it.
- The jolt floor is 0.8.25. A File part is typed by `Files/probeContentType`, else `application/octet-stream`, as in `babashka.http-client`.

### Fixed

- Keyword header names were sent as ":name" by the `HttpURLConnection` shim.
- The runtime's `java.net.URI` constructors are used, so a checked `URISyntaxException` is no longer turned into `IllegalArgumentException` and illegal characters are quoted.

## [0.1.6] - 2026-10-28

### Changed

- Maintenance release with no change to the library.

## [0.1.5] - 2026-10-15

### Added

- A default `User-Agent` when the caller sets none: `Jolt/<version>` through `HttpURLConnection` (after `http.agent` when set) and `Jolt-http-client/<version>` through `java.net.http`. A caller's own header wins. (#40)

## [0.1.4] - 2026-10-15

### Changed

- jolt-crypto is bumped to v0.2.0. (#38)

## [0.1.3] - 2026-10-13

### Fixed

- clj-http-lite's `:as :stream` returns as the headers arrive and streams the body off the wire, so an SSE feed no longer comes out in one piece at the end. The connection returns to the pool when the body is read to its end and is closed on an early close, a disconnect or a failed read.
- `openStream` throws on an error status, as on the JVM.

## [0.1.2] - 2026-10-09

### Fixed

- A request timeout is reported as `HttpTimeoutException`, as `java.net.http` does. (jolt-lang/jolt#1282)
- When `set-max-response-ms!` is set, the error names the deadline that actually fired.

## [0.1.1] - 2026-10-08

### Fixed

- On Windows the system certificate store is loaded too, so a shipped app has CAs for verified handshakes.
- A failed handshake names the certificate problem, or the first OpenSSL error, instead of only `SSL_get_error=1`.

## [0.1.0] - 2026-10-02

### Changed

- The jolt floor is 0.8.16.
- jolt-crypto is bumped to v0.0.10. It no longer falls back to Apple's libcrypto stub, which aborted the process on a Mac without OpenSSL.

### Removed

- The `CompletableFuture` claim, now that jolt provides the class. `sendAsync` still returns this library's own future. (#32)

## [0.0.17] - 2026-09-30

- A blocking connect interrupted by a signal (EINTR) is now waited on instead of treated as a failed address, which reported "connection refused" for a listening server. The timed connect path retries an interrupted poll too, and a connect failure that isn't a refusal names its errno.
- Closing a TLS stream twice no longer closes a reused fd or double-frees the SSL.
- Server-side TLS streams free their per-connection SSL_CTX, and a failed server handshake no longer leaks the SSL and context.

## [0.0.16] - 2026-09-30

- jolt-crypto bumped to v0.0.9 (now jolt-lang/crypto). It fixes MessageDigest/Mac/Signature/Cipher ignoring off/len in the (bytes, off, len) overloads, which hashed a buffer's stale tail in any streaming loop (jolt-lang/crypto#12), and the quadratic MessageDigest.update the old pin still had.
- `jolt -M:test` now actually runs the clj-http-lite suites; it had been running 0 tests.

## [0.0.15] - 2026-09-24

The socket transport had no Windows branch. It never called `WSAStartup`, so every request failed at `getaddrinfo` with `UnknownHostException` (#28). `jolt.http.net` now loads `ws2_32` by name and initializes Winsock on the first connect. On Windows it uses `closesocket`, `ioctlsocket(FIONBIO)` for the non-blocking connect and `WSAPoll` (with Winsock's own `POLLRDNORM`/`POLLWRNORM` bits) in place of `fcntl`/`poll`. `SO_RCVTIMEO` is set as a DWORD of milliseconds, and recv/send failures are classified by WSA code rather than errno.

The initialization is done in the library instead of through the runtime's `jolt.winsock`, which shipped in jolt 0.8.11; the floor stays at 0.8.9. POSIX behaviour is unchanged. CI has no Windows leg: the platform constants are pinned by a host-independent test, and the Windows syscall paths were checked against the runtime's own Winsock layer.

Suites on jolt 0.8.9: `-M:test` 95 tests / 279 assertions, `-M:bhctest` 56 / 191, `-M:wstest` 17 / 79, `-M:tlstest` 11 / 23, `-M:timeouttest` 15 / 30. (#29)

## [0.0.14] - 2026-09-19

The `java.net.http` shim applied `HttpRequest.timeout` as the socket's `SO_RCVTIMEO` for the whole exchange, so a streamed body (`ofInputStream`) whose peer paused past the timeout threw `SocketTimeoutException "Read timed out"`, and a buffered one (`ofString`) failed mid-body. Real `java.net.http` cancels the request timer once the response headers arrive; an in-flight body is not bounded by it, so an SSE feed, token stream or log tail that idled past `:timeout` died on jolt and streamed on the JVM (#26).

Now the timeout is done the moment the headers are in: `read-response` clears `SO_RCVTIMEO` after the header read and the body, streamed or buffered, is bounded only by `set-max-response-ms!` and the caller. A peer that never sends headers still fails at the timeout, as `java.net.http` throws `HttpTimeoutException` there. `discard-body!` re-arms the socket timeout before draining a redirect/401 body nobody is reading, so a stalled one cannot park the drain.

Measured against babashka 1.13.222 with the issue's repro: the JVM blocks past the 800ms timeout and fails only when the server closes at ~5s; jolt on this release does the same where v0.0.13 threw at 802ms. `ofString` with a body completing 3s past an 800ms timeout returns normally on both.

Suites on jolt 0.8.9: `-M:test` 92 tests / 251 assertions, `-M:bhctest` 56 / 191, `-M:wstest` 17 / 79, `-M:tlstest` 11 / 23, `-M:timeouttest` 15 / 30. (#27)

## [0.0.13] - 2026-09-19

jolt 0.8.9 carries `java.util.zip` on the zlib every binary links, and drops this library's `:jolt/provides` claims on `GZIPInputStream`, `GZIPOutputStream`, `InflaterInputStream`, `DeflaterInputStream` and `Inflater` with a warning naming it. The claims are gone, with the shims behind them (`jolt.http.zlib`), the libz native declaration and its Windows-candidates test — a library zlib would only sit ahead of the runtime's registered one. `babashka.http-client`'s own deflate detection (mark, read the zlib header, reset, choose a raw `Inflater`) does the work the one-argument `InflaterInputStream` shim used to guess at, over the mark/reset support `jolt.http.core` already had.

`:jolt/min-version` is `0.8.9`: an older jolt has neither the classes nor the runtime's answer for them, so gzip responses would fail to decode there. On 0.8.9, v0.0.12 keeps working with the warning; this release is the one without it.

Suites on the released 0.8.9: `-M:test` 92 tests / 251 assertions, `-M:bhctest` 55 / 190, `-M:wstest` 17 / 79, `-M:tlstest` 11 / 23. (#25)

## [0.0.12] - 2026-09-18

The libz native spec declared :darwin and :linux only, and jolt.main/load-natives!
reads exactly the key the running platform selects, so on Windows the search
was empty: every app depending on this library failed at load with "required
native library z not found — tried []", however completely zlib1.dll was on
PATH, and gzip (java.util.zip.*, Content-Encoding: gzip) never worked there
(jolt-lang/jolt#990, #23).

deps.edn now declares :windows ["zlib1.dll" "z.dll" "libz.dll"]. zlib1.dll is
what zlib's own Windows builds ship (Git for Windows, winlibs, vcpkg) and no
naming convention derives it from "z" — jolt main's newer conventional-name
fallback tries z.dll, libz.dll and a z-*/libz-* glob, never zlib1.dll — so it
has to be written down. The names are bare, so the standard loader search
order applies: beside jolt.exe and anywhere on PATH. A new test holds every
shared-object spec to :darwin/:linux/:windows, since CI has no Windows leg.

This gets the library loading and gzip working on Windows. The socket layer is
still POSIX (fcntl/poll/close), so HTTP transport there remains open.

Also closes #6: self-signed-ssl-get was never flaky — the fixture's cert path
came from JOLT_PWD alone (fixed in v0.0.5, #12). Re-verified with 500
consecutive iterations; the stale note in timeout_runner.clj is gone.

Green on jolt 0.8.1 and 0.8.8: test 93/260, bhctest 55/190, wstest 17/79,
tlstest 11/23, timeouttest 12/23, zlibtest.

## [0.0.11] - 2026-09-16

`:as :stream` returned a ByteArrayInputStream over a body the transport had
already read to EOF, so a response that does not end never returned, and every
SSE consumer on jolt (LLM token feeds, MCP text/event-stream, log tailers) had
to shell out to curl — where --max-time is a total deadline, and a stream
longer than :timeout died mid-flight (jolt-lang/jolt#1007, #1017).

The response now comes back the moment the headers are in, and the body is
pulled off the socket piece by piece under the same framing the buffered path
applies — Content-Length, chunked, or the peer's close — so the stream ends
where the body ends, not where the connection does. It is a reify
java.io.InputStream, which jolt drives through read(byte[],int,int), so
io/reader, slurp and io/copy read it block by block instead of draining it.
mark/reset replays what was read since the mark, which babashka.http-client's
deflate detection depends on.

:timeout now bounds the time to the response and no longer cuts a body in
flight; a streamed body is bounded by the socket's inactivity timeout, plus
set-max-response-ms! for an app that wants a total cap. A streamed response
owns its connection: released to the pool when read to the end, closed on
early close or a read failure. Chunked trailers are consumed in both readers,
so a trailer no longer lands in front of the next response on a reused
connection (pre-existing in the buffered path).

Version-gated, not floor-raising: a usable reify InputStream needs the
abstract-class method inheritance jolt gained in 0.8.8, so below that the
transport keeps the buffered path. CI now runs both legs, 0.8.1 and 0.8.8.

Issue repro (a chunk every 200 ms, {:as :stream :timeout 1000}): call returns
in 14 ms instead of ~226, 40 of 40 ticks over 8 s instead of 5 cut at 1.2 s,
clean close instead of Broken pipe.

Known gap outside this repo: (line-seq (io/reader (:body r))) still blocks
until EOF because jolt's line-seq drains its reader. Use .readLine on a
BufferedReader until jolt's fix lands; the README says so.

Green on jolt 0.8.1 and 0.8.8: test 91/250, bhctest 55/190 (179 on the
floor), wstest 17/79, tlstest 11/23, timeouttest 12/23, zlibtest.

## [0.0.10] - 2026-09-11

struct addrinfo's field order is a libc property, not a platform constant.
glibc puts ai_addr before ai_canonname (offset 24); the BSD-derived libcs —
macOS and Android's bionic — put ai_canonname first (32). The offset was
picked by os.name, and Android reports "Linux", so on every Android device
the walk read ai_canonname (NULL, since these hints request no canonical
name) as the sockaddr: connect(2) failed EFAULT and every platform-transport
request came back "connection refused".

jolt.http.net now probes the first getaddrinfo result instead. The word at 24
is NULL under the BSD layout and a sockaddr under glibc, and a sockaddr's
sa_family is the same number the node reports in ai_family — so comparing
those two separates the layouts without depending on which families the hints
ask for. The layout cannot change mid-process, so the answer is cached. macOS
and Linux/glibc resolve to exactly the offsets they used before.

Also writes pollfd.events as the 16-bit field it is at all three poll sites
(jolt.ffi has had :uint16 since 0.7.21, below this project's 0.8.1 floor),
replacing a packed :int write that assumed a little-endian host.

Verified on Termux (bionic, aarch64) by the contributor, and green on
jolt 0.8.6/glibc: test 91/250, bhctest 45/158, wstest 17/79, tlstest 11/23,
zlibtest.

## [0.0.9] - 2026-09-09

Response bodies were assembled one boxed Byte per byte, so an 8MB download took
39 seconds against 1.3ms for the socket layer to read the same bytes. Bulk moves
go through System/arraycopy now and the body is sliced out of the header buffer
rather than round-tripped through a latin1 String: 24ms on jolt 0.8.5, 295ms on
the 0.8.1 floor.

Response framing came from the connection closing, which only worked because
every request forced `Connection: close`. Against a peer that ignores it, a
complete Content-Length response blocked for the whole read timeout and then
failed on a response that had already arrived. Framing now follows what the
response declares — Content-Length, chunked, or the bodyless cases (HEAD, 204,
304, 1xx) — with read-to-close as the fallback rather than the rule.

That makes keep-alive possible, so connections are pooled per origin. A socket
the peer already retired is detected before use, and a reused connection that
answers with nothing at all is retried once on a fresh one. Ten sequential
https://example.com GETs: 308ms pooled against 1184ms. SSL_CTX is cached per
client configuration too — a verifying one loads the platform CA bundle, 5.7ms
that was being paid per request. `jolt.http.core/pool-enabled?`, `pool-idle-ms`,
`pool-max-per-key` and `pool-clear!` control it.

Relative Location headers resolved against protocol://host plus the reference,
dropping the port and the base directory, so from http://h:9000/deep/x a
`Location: target` went to http://h/target. Reference resolution is RFC 3986 now,
dot segments included. URL fragments were being sent as part of the request
target, IPv6 literals did not parse at all, and BodyPublishers/ofFile slurped the
path as text, so any file that was not valid UTF-8 was silently corrupted.
Cookies ignored Secure and never expired, so a Secure cookie went out over
plaintext and Max-Age=0 — how a server deletes one — kept it forever. WebSocket
reassembly recopied the whole pending buffer per read and per frame; a 4MB
message took over 90 seconds.

Two changes are visible to working code. Setting `content-length`, `connection`,
`host`, `upgrade` or `expect` on a request now raises IllegalArgumentException,
as java.net.http does — before, a caller's value joined ours on the wire as
"Content-Length: 4, 4", which RFC 7230 3.3.3 makes an unrecoverable framing
error. And requests no longer carry `Connection: close`, because they are
persistent by default.

Still read in full: `:as :stream` is a stream over the complete body, so an
endless response such as an SSE feed never returns.

## [0.0.8] - 2026-09-07

Reads are interruptible: recv-bytes waits for readability in 250 ms slices and checks Thread/interrupted between them, throwing InterruptedException, so a caller cancelling a request gets its thread back within a slice instead of after the socket timeout. The socket timeout remains the bound on the read; TLS reads included.

## [0.0.7] - 2026-09-06

### Fixed

- The connect retry no longer recurs across a `try`, which jolt refuses as of 0.8.2. The library builds there again.

### Changed

- jolt-crypto is bumped to its head, which declares `:jolt/provides`.

## [0.0.6] - 2026-09-01

### Changed

- `jolt.ffi/write` calls use jolt 0.8.0's argument order, with the value before the offset. `deps.edn` declares `:jolt/min-version "0.8.0"`.

## [0.0.5] - 2026-08-25

Fixes the self-signed-ssl-get failure and the exception reporting that made it unreadable.

- The integration fixture now falls back to user.dir when JOLT_PWD is unset, so the TLS test server finds its cert outside CI (the actual "flake")
- recv/send classify by errno: ECONNRESET/EPIPE report as SocketException instead of a bogus "Read timed out"; EINTR retries
- TLS handshake transport failures surface as SSLException (javax.net parity), and SSLException messages now actually reach .getMessage
- jolt 0.7.19 is the minimum: jolt.io-poller supplies errno, and jolt's own byte streams replace the process-wide shims

## [0.0.4] - 2026-08-21

### Added

- The `ByteArrayInputStream` shim supports `readAllBytes`, `readNBytes`, `transferTo`, `skip`, `markSupported`, `mark` and `reset`.

### Fixed

- The shim no longer replaces jolt's own byte streams when jolt's answer the whole surface it provides. It was process-wide and measured about 3000 times slower per byte.

## [0.0.3] - 2026-08-07

### Added

- `:conn-timeout` bounds the connect itself. It flows through `tls-connect` and both platform paths.
- `set-max-response-ms!` sets a total deadline for a response, so a peer that trickles bytes can't run a request forever. The default is unbounded.
- The EPL-2.0 licence.

### Fixed

- A timed-out address retires that address instead of ending the whole connect, so a broken-IPv6 network no longer fails a request that the A record would have served.
- `fcntl` F_SETFL and `getsockopt` results are checked.
- `:socket-timeout` is applied on https. Before, a silent peer parked the calling thread forever.
- `jolt.http.tls` loads libcrypto and libssl itself before its bindings resolve, so a process that loaded LibreSSL first no longer mixes the two. This also fixes https from a jolt build binary.
- `ByteArrayInputStream.read()` returns an unsigned byte, so drain loops no longer stop at the first non-ASCII byte.

## [0.0.2] - 2026-07-19

### Added

- `babashka.http-client` runs on jolt unchanged through the `java.net.http` shim: require `jolt.http.platform` first.
- The shim gains `HttpRequest.Builder` `headers`, `expectContinue` and `version`, `BodyPublishers` `ofInputStream` and `ofFile`, and `BodyHandlers` `ofInputStream`.
- `HttpClient.Version` and the response's `version`, so the version keyword can be recovered.

### Changed

- `HttpHeaders.map()` lowercases names, as `java.net.http` does.

## [0.0.1] - 2026-06-27

First tagged release. Reference as a jolt git dependency via deps.edn with :git/url and this commit's SHA.
