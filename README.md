# jolt-lang/http-client

HTTP for [Jolt](https://github.com/jolt-lang/jolt): the JVM networking APIs that
Clojure HTTP clients are written against, supplied as Jolt host shims over BSD
sockets and OpenSSL through `jolt.ffi`. Jolt has no JVM, so none of
`java.net.URL`, `java.net.http.HttpClient` or `javax.net.ssl` exists until this
library installs them — the same approach
[jolt-lang/router](https://github.com/jolt-lang/router) uses for reitit.

Two clients run on it unmodified:

```clojure
;; clj-http-lite, re-exported as jolt.http-client
(require '[jolt.http-client :as http])
(http/get "https://example.com")
(http/post "https://example.com/x" {:body "{\"a\":1}" :content-type :json})

;; babashka.http-client, straight from Maven
(require '[jolt.http.platform])            ;; installs the shims
(require '[babashka.http-client :as bb])
(bb/get "https://example.com" {:query-params {"q" "jolt"}})
(bb/post "https://example.com/upload" {:multipart [{:name "f" :content (io/file "x")}]})
(bb/get "https://example.com" {:async true})
```

### babashka.http-client's request options on `jolt.http-client`

`jolt.http-client` takes clj-http-lite's request map plus the options below
from babashka.http-client, so a request written for either client works on the
lighter one. This includes multipart, which clj-http-lite does not have:

```clojure
(http/post "https://example.com/upload"
           {:multipart [{:name "title" :content "Holiday"}
                        {:name "photo" :content (io/file "beach.png")}   ; filename + image/png
                        {:name "raw" :content (byte-array [1 2 3]) :file-name "x.bin"}]})
(http/put "https://example.com/form" {:form-params {:a 1}})          ; any method, not only POST
(http/get "https://example.com/q?x=1" {:query-params {:a [1 2]}})   ; ?x=1&a=1&a=2
(http/get url {:basic-auth {:user "u" :pass "p"}
               :headers {:authorization "Bearer t"}                  ; keyword header names
               :throw false :as :bytes})
@(http/get url {:async true :async-then :body :async-catch (fn [{:keys [ex-data]}] (:status ex-data))})
(http/patch url {:body "x"})
```

| Option | |
| --- | --- |
| `:multipart` | parts `{:name :content :file-name :content-type :part-name}`. `:content` is a string, File, byte array or InputStream. A File with no `:content-type` is typed by `Files/probeContentType`, as on the JVM. |
| `:form-params` | url-encoded on every method but GET and HEAD |
| `:query-params` | appended to a query the URL already has; any collection value repeats the key |
| `:basic-auth` | also `{:user :pass}` |
| `:headers` | keyword names are sent as their name |
| `:throw` / `:as :bytes` | babashka's spellings of `:throw-exceptions` / `:as :byte-array` |
| `:async` | answers a future. `:async-then` and `:async-catch` work as in babashka, and the catch fn gets `{:ex :ex-cause :ex-data :ex-message :request}`. |

The multipart body (`jolt.http.multipart`) and these options are ported from
[babashka/http-client](https://github.com/babashka/http-client), Copyright (c)
Michiel Borkent, MIT License (the license text is in
`licenses/babashka-http-client.LICENSE`). Its multipart is in turn inspired by
[hato](https://github.com/gnarroway/hato), MIT License.

An app that only reaches for the classes gets them without any require of ours:
`deps.edn` declares them under `:jolt/provides` (RFC 0014), so jolt autoloads the
namespace that installs them. That is also what makes a client compiled from a
jar work — a dependency namespace resolves its class references before any
require of ours could run.

## What it provides

| JVM API | Jolt shim |
| --- | --- |
| `java.net.URL`, `HttpURLConnection` | hand-rolled HTTP/1.1 over BSD sockets via `jolt.ffi` (`jolt.http.core` / `jolt.http.platform`) |
| `java.net.http.HttpClient` (JDK 11+) | `jolt.http.jdk` — client/request/response builders, `BodyPublishers`/`BodyHandlers`, `HttpHeaders`, over the same transport |
| `java.net.http.WebSocket` | `jolt.http.websocket` — RFC 6455 client (handshake, frame codec, listener callbacks) |
| `java.net.ProxySelector`, `Proxy`, `CookieManager`, `Authenticator` | real routing, not just constructors — see below |
| `javax.net.ssl` (`SSLContext`, `SSLParameters`, key and trust managers) | the system **OpenSSL** via `jolt.ffi`, memory-BIO TLS over the socket (`jolt.http.tls`), including PKCS#12 key and trust stores |
| `java.security.KeyStore` (`PKCS12`) | a real PKCS#12 store that reads and writes what the JDK's does (`jolt.http.pkcs12`), see [KeyStore](#keystore) |
| `java.io` byte streams, `java.io.SequenceInputStream` | jolt's own streams where it has them, shims where it does not |

`java.util.zip` (gzip, deflate, raw deflate) is jolt's own, on the zlib every
jolt binary links. The native libraries (libc sockets, OpenSSL) are declared in `deps.edn`
under `:jolt/native`; jolt loads them before the namespaces are required.

On Windows the sockets are Winsock, not libc: `jolt.http.net` loads `ws2_32` by
name and runs `WSAStartup` on the first connect, and uses Winsock's constants and
error codes (a WSA code, not errno) throughout. It does that itself rather than
through the runtime's `jolt.winsock`, which shipped in jolt 0.8.11 — this library
declares a lower floor and would fail to load there otherwise.

## Client options

Everything `babashka.http-client`'s `client` accepts is honoured at send time,
not merely stored:

- **`:proxy`** — a map, or a function of the request URI, or a `ProxySelector`.
  Plain http goes through the proxy as an absolute-form request line; https
  tunnels with `CONNECT` and runs the TLS handshake inside the tunnel, so the
  proxy never sees plaintext.
- **`:cookie-handler`** — `:accept-all` / `:accept-none` / `:original-server`
  (RFC 6265 domain matching). Cookies are stored from `Set-Cookie` and sent back
  on later requests through the same client.
- **`:ssl-context`** — `{:insecure true}` to accept any certificate, or
  `:key-store` / `:trust-store` PKCS#12 files with their passwords. A trust store
  replaces the platform CA set, the way a `TrustManagerFactory` over a truststore
  does on the JVM.
- **`:authenticator`** — `{:user … :pass …}` answers a `401` by retrying once with
  Basic credentials.
- **`:follow-redirects`** — `:never` / `:normal` / `:always`, with `:normal`
  refusing an https→http downgrade like `java.net.http`.
- **`:connect-timeout`**, and per-request `:timeout`, which bounds the exchange
  up to the response. It does not cut a body that is already arriving, the same
  as `HttpRequest.timeout` on the JVM — see `:as :stream` below.

Not emulated: HTTP/2 (`:version :http2` is accepted and the exchange is
HTTP/1.1), request `:priority`, and a caller-supplied `:executor` — the async
send runs on jolt's own future pool. Each is recorded on the client and read
back, so a caller that sets and inspects one sees what it set. WebSocket
negotiates no extensions, so no `permessage-deflate`.

`:as :stream` is live on both clients — `BodyHandlers/ofInputStream` on
`babashka.http-client`, `HttpURLConnection.getInputStream` under `clj-http-lite`:
the response comes back as soon as the headers are in and the body is pulled off the socket as it is read,
so an SSE feed, an LLM token stream or a log tail works. The stream is framed by
the response — `Content-Length`, chunked, or the peer's close — so it ends where
the body ends. `slurp`, `io/copy`, `io/reader` and `mark`/`reset` all work on it.

What bounds a streamed body is inactivity, not total duration. On the
`clj-http-lite` side that is still the socket read timeout (`:socket-timeout`,
between reads). On the `babashka.http-client` side it is nothing at all by
default: `HttpRequest.timeout` is cancelled once the response headers arrive,
exactly as `java.net.http` behaves, so a body read that outlives it blocks on
rather than being cut (#26). For a hard total cap,
`jolt.http.platform/set-max-response-ms!` still applies to every response,
streamed or not.

The live stream is a reify `java.io.InputStream`, which needs the abstract-class
method inheritance jolt gained in 0.8.8. The declared floor is above that now,
but the transport still probes for one, and on a jolt without it keeps reading
bodies to completion, so `:as :stream` is a stream over a finished body.

`clj-http-lite` reads every other `:as` by draining that same stream, so its
buffered coercions, gzip/deflate decoding included, are unchanged.

Two things to know. The connection belongs to the stream until the body is read
to its end or the stream is closed, so a caller that abandons a stream should
`.close` it. And `line-seq` reads its reader to the end on jolt today, so read a
live stream with `.readLine` on a `BufferedReader` rather than through
`line-seq` until jolt's own `line-seq` is lazy.

Restricted request headers behave as `java.net.http` does: setting
`content-length`, `connection`, `host`, `upgrade` or `expect` on a request is an
`IllegalArgumentException`, because the client owns them.

A request whose caller sets no `User-Agent` names jolt, the way the JDK names
itself: `Jolt/<version>` through `HttpURLConnection` (and so `jolt.http-client`),
after the `http.agent` property when that is set, and `Jolt-http-client/<version>`
through `java.net.http`. A `User-Agent` the caller sets is sent instead. Some
APIs' CDNs refuse a request with none.

## KeyStore

`KeyStore/getInstance "PKCS12"` is a working key store, not a carrier for bytes.
It reads a PKCS#12 file the way the JDK's `PKCS12KeyStore` does, so the aliases
come from each bag's friendlyName (lowercased), a key pairs with its certificate
by localKeyID and its chain is built by issuer, and a certificate is a trusted
entry only when it carries Oracle's trusted-key-usage attribute (what
`keytool -importcert` writes, or `openssl pkcs12 -export -jdktrust
anyExtendedKeyUsage`). Certificates are jolt-crypto's `X509Certificate` and keys
its `PrivateKey`, and `getEncoded` on either gives the same bytes the JVM does
for the same store.

`load` (with a stream, or `nil` for an empty store), `aliases`, `containsAlias`,
`size`, `isKeyEntry`, `isCertificateEntry`, `getCertificate`,
`getCertificateChain`, `getKey`, `setKeyEntry`, `setCertificateEntry`,
`deleteEntry` and `store` all work, and they fail with the JDK's exceptions and
messages: a wrong store password is an `IOException` "keystore password was
incorrect", a wrong key password an `UnrecoverableKeyException`, a store used
before `load` a `KeyStoreException` "Uninitialized keystore". `store` writes
what the JDK's `KeyStore` and `keytool -list` read back with the same aliases
and entry kinds (checked on JDK 11, 21 and 25), in the JDK's own defaults:
AES-256-CBC under PBKDF2 with HMAC-SHA256, a SHA-256 MAC, 10000 iterations.

A store built or changed in memory works as an `:ssl-context` key or trust store
too. The key and trust manager factories take its entries when they are
initialised, as on the JDK, so a change made after that reaches no client
built from them. A trust manager gets certificates only: the trusted entries
and each key entry's own certificate, which is what the JDK's trusts. A key
manager gets the key entries under the factory's password, and the default
algorithm, `SunX509`, opens every key at `init` and fails there with the JDK's
`UnrecoverableKeyException` when the password does not; `PKIX` waits until a
handshake needs the key.

A store that was loaded and never changed reaches OpenSSL as the bytes it was
loaded from, which is how it worked before `KeyStore` had entries of its own.
One consequence differs from the JDK: a PKCS#12 holding only plain certificate
bags, such as `openssl pkcs12 -export -nokeys` writes without `-jdktrust`, has
no entries on the JDK but still serves here as a trust store of those
certificates. Those certificates stay in its trust material after the store is
changed, though they are still not entries. A changed store's CA certificates
from a key entry's chain are not trust anchors, as on the JDK, where the
unchanged file's are, because OpenSSL reads every certificate in it.

`PKCS12` is a type, and so is `JKS`, because JDK 9 and later read a PKCS12
file through a `JKS` instance. Its content must still be PKCS12: a JKS-format
file is refused at `load` with an `IOException` that says so, and `store`
writes PKCS12 where the JDK would write JKS for a `JKS` instance it loaded
with `nil`. `JCEKS` and the rest throw `KeyStoreException` "`<type>` not found";
the JDK has a `JCEKS` provider, but it refuses a PKCS12 file too. Secret-key entries, the
`KeyStore.Builder`/`ProtectionParameter` forms, `getCreationDate` and
`getCertificateAlias` are not implemented. Input that is not PKCS#12 at all is
an `IOException`, where the JDK's DER parser may throw its `EOFException`
subclass instead. A store whose certificates are under RC2-40, which OpenSSL 1.1
and older JDKs wrote by default, needs OpenSSL 3's legacy provider; without it
`load` fails with an `IOException` naming the cipher error rather than the
password, since the MAC shows the password was right. `getKey` on a key under
RC2-40 fails the same way, naming the cipher error.

## Connections

Connections are pooled and reused per origin. HTTP/1.1 is persistent by default,
so a request carries no `Connection: close` and the socket goes back to the pool
when the response framed itself with `Content-Length` or chunked encoding and the
server did not ask to close. Reuse is what makes a second request to the same
host cost a round trip instead of a connect plus, for https, a full TLS
handshake: ten sequential `https://example.com` GETs measured 308 ms pooled
against 1184 ms without.

A peer can retire a pooled connection between requests and nothing can rule that
out in advance. Two things cover it: a socket the peer has already closed is
detected and dropped before it is used, and a reused connection that answers with
no bytes at all is retried once on a fresh one. That retry covers only idempotent
methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`), as RFC 9110 §9.2.2
asks. A peer that read a `POST`, acted on it and died before answering leaves the
same trace as one that never read it, so a `POST` or `PATCH` gets the
`EOFException` (or `SocketException`) instead of being sent a second time.

The knobs live in `jolt.http.core`, and apply process-wide:

```clojure
(reset! jolt.http.core/pool-enabled? false)   ;; one connection per request
(reset! jolt.http.core/pool-idle-ms 5000)     ;; how long an idle connection is kept
(reset! jolt.http.core/pool-max-per-key 8)    ;; idle connections kept per origin
(jolt.http.core/pool-clear!)                  ;; close and forget everything pooled
```

TLS contexts are shared too: an `SSL_CTX` is cached per client configuration
rather than built per request, which matters because a verifying one loads the
platform CA bundle (5.7 ms against 0.09 ms for `:insecure true`).

## Timeouts

`:conn-timeout` and `:socket-timeout` are milliseconds, and both are off unless
you pass them.

```clojure
(http/get "https://example.com" {:conn-timeout 2000 :socket-timeout 10000})
```

`:conn-timeout` bounds each connect attempt, the way `java.net.Socket`'s does —
a name resolving to a dead address and a live one still connects, and the dead
one costs at most the timeout instead of the kernel's SYN retry window (~75s on
macOS, ~130s on Linux). `:socket-timeout` bounds each individual read.

Neither bounds a peer that keeps trickling bytes: every read beats the read
timeout, so the response never ends. `(jolt.http.platform/set-max-response-ms!
ms)` caps the total wall-clock time of a response body across all reads. It
applies process-wide, and is nil (uncapped) by default. A per-request
`:timeout` on the `babashka.http-client` side does not do this: like
`HttpRequest.timeout`, it is cancelled once the response headers arrive and
leaves an arriving body alone.

## Requirements

- jolt 0.8.25 or newer, declared as `:jolt/min-version`. 0.8.25 is where
  `Files/probeContentType` answers as the JDK does, which types multipart
  File parts, and it fixes 0.8.24's `BufferedInputStream`, which could not
  mark or reset a wrapped stream and so failed deflate responses through
  `babashka.http-client`. (0.8.16 is where
  `java.util.concurrent.CompletableFuture` entered the runtime; `sendAsync`
  still returns this library's own future, and a bare `CompletableFuture`
  reference gets jolt's class.) 0.8.9 is where
  `java.util.zip` entered the runtime, on the zlib every jolt binary links;
  this library's gzip and deflate decoding runs on those classes and no
  longer ships a libz shim of its own. (The earlier floor, 0.8.1, was
  `java.util.concurrent`'s executor interfaces, which
  `babashka.http-client`'s `->Executor` needs.)
- OpenSSL 3 (`libssl`/`libcrypto`) for https. jolt-crypto binds functions
  only OpenSSL 3 has and no longer looks for the 1.1 libraries.

## Server-sent events

`jolt.http.sse` reads a `text/event-stream` body as events, by the WHATWG
parsing rules, over `:as :stream`:

```clojure
(require '[jolt.http.sse :as sse])

(def sub (sse/subscribe! {:url "http://localhost:3000/events"}
                         {:on-event (fn [{:keys [event data id]}] (prn event data))
                          :on-retry (fn [ms] ...)          ; the server's retry:
                          :on-close (fn [{:keys [id error closed?]}] ...)}))
((:close sub))     ; stop: aborts the read and drops the connection
```

`subscribe!` takes any request map (`:method`, `:body`, `:headers`), sends
`Accept: text/event-stream` and, with `:last-event-id`, `Last-Event-ID`, and
reads on a future. A reply that is not an event stream goes to `:on-response`
instead. It reads one stream: reconnecting is the caller's policy, and
`:on-close` hands over what a reconnect needs. `parse-line` and `parse-lines`
are the parser alone, pure.

## Namespaces

| | |
| --- | --- |
| `jolt.http-client` | the public clj-http-lite API, plus babashka.http-client's request options |
| `jolt.http.multipart` | multipart/form-data bodies, ported from babashka.http-client |
| `jolt.http.core` | the HTTP/1.1 engine: transport, URL parser, request/response codec — shared, so the two client surfaces cannot drift |
| `jolt.http.net` | BSD sockets over `jolt.ffi` |
| `jolt.http.tls` | OpenSSL, including PKCS#12 stores and `CONNECT`-tunnel wrapping |
| `jolt.http.pkcs12` | PKCS#12 read and written by the JDK's rules, for `java.security.KeyStore` |
| `jolt.http.platform` | `java.net.URL` / `HttpURLConnection` / byte streams / `java.util.zip`; requiring it installs everything |
| `jolt.http.jdk` | `java.net.http` and the `java.net` / `javax.net.ssl` classes around it |
| `jolt.http.websocket` | RFC 6455 |
| `jolt.http.sse` | server-sent events: a `text/event-stream` body read as events |

## Tests

Six suites, each its own process — they bind their own ports and stand up their
own servers. CI runs all of them except `:timeouttest`.

```
jolt -M:test          # the HTTP/1.1 engine itself (jolt.http.core-test: URL
                      # parsing, RFC 3986 reference resolution, request
                      # serialisation, response framing, connection reuse), plus
                      # clj-http-lite's own client, links and integration suites,
                      # vendored under test/clj_http/lite, with in-process
                      # plaintext + TLS servers in place of the Jetty subprocess
                      # (and jolt.http.keystore-test: KeyStore against what
                      # the JVM reports for the stores in test/resources/keystores)
jolt -M:bhctest       # babashka.http-client, unmodified from Maven, over the
                      # java.net.http shim — request/response surface,
                      # interceptors, :async, multipart, proxy, cookies, auth
jolt -M:wstest        # RFC 6455: the frame codec both directions, plus
                      # babashka.http-client.websocket against an echo server
jolt -M:tlstest       # ssl-context, PKCS#12 key/trust stores, CONNECT
                      # tunnelling, wss — the server is self-signed, so the
                      # default client must refuse it
jolt -M:timeouttest   # timeout/deadline regressions; stalls connections on
                      # purpose. One case loads jolt.nrepl in a subprocess and
                      # fetches https://example.com, so it needs network egress.
```

Values the suites assert on — the bytes `java.net.http` puts on the wire, what
`java.net.URL`/`URI` getters return, what `java.net.URI/resolve` makes of a
relative `Location`, which request headers the JDK refuses, and when a cookie is
withheld — were measured against a real JDK rather than recalled.

The `:bhctest` multipart case parses the body the client built with
[jolt-lang/multipart](https://github.com/jolt-lang/multipart), so it asserts on
the parts rather than on a byte blob.

## Releasing

`CHANGELOG.md` lists changes under `## [Unreleased]` as they merge. To cut a
release:

1. In a PR, move those entries under a new `## [X.Y.Z] - YYYY-MM-DD` heading,
   leave `## [Unreleased]` empty above it, and merge.
2. Tag the merge commit on main and push the tag:
   `git tag -a vX.Y.Z -m vX.Y.Z <sha> && git push origin vX.Y.Z`.

The tag runs `.github/workflows/release.yml`: the checks run against the
tagged commit, the tag is checked to be on main, and a GitHub release is
published with that version's changelog section as its notes. The
[cascade](https://github.com/jolt-lang/ci-builds) also tags this repo when it
moves a jolt-lang pin; a tag with no changelog section gets GitHub's generated
notes instead. A tag that fails makes no release. Fix forward and tag the next
version.
