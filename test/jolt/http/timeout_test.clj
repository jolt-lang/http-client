(ns jolt.http.timeout-test
  "Regressions for two bugs that were only reachable over https.

  Both were invisible to the existing suite because it exercises the TLS path
  only against a server that answers promptly, in a process where nothing else
  had touched jolt.ffi first."
  (:require [clojure.test :refer [deftest is]]
            [clojure.string :as str]
            [jolt.process :as p]
            [jolt.http.core :as core]
            [jolt.http.net :as net]
            [jolt.http.tls :as tls]
            [jolt.http.platform :as platform]
            [jolt.http.test-server :as srv]
            [jolt.http-client :as http]))

;; --- a TLS server that answers the handshake and then goes silent -----------
;; The point is a peer that is reachable and healthy-looking at connect time and
;; then never sends a byte. That is what a wedged model provider looks like, and
;; it is the case a read timeout exists for.

(def ^:private cert (str (System/getProperty "user.dir") "/test/resources/cert.pem"))
(def ^:private key  (str (System/getProperty "user.dir") "/test/resources/key.pem"))

(defn- start-stalling-tls [port]
  (let [fd (srv/listen-socket port)
        running? (atom true)
        held (atom [])]
    (future
      (loop []
        (let [raw (srv/accept-raw fd)]
          (when @running?
            (when-not (neg? raw)
              ;; Complete the handshake, read the request, then hold the
              ;; connection open forever. Keep a reference so nothing closes it.
              (future (try (let [st (tls/tls-wrap-server raw cert key)]
                             ((jolt.host/ref-get st :read) st nil)
                             (swap! held conj st))
                           (catch Throwable _ nil))))
            (recur)))))
    {:fd fd :port port :running running? :held held}))

(deftest https-honours-socket-timeout
  ;; connect-stream dropped read-timeout on the https branch, so SO_RCVTIMEO was
  ;; never applied to the socket underneath OpenSSL and recv parked forever. A
  ;; timed deref cannot preempt a thread inside a blocking FFI call, so this was
  ;; unrecoverable from inside the process rather than merely slow.
  (let [port 18443
        srv (start-stalling-tls port)]
    (try
      (let [t0 (System/currentTimeMillis)
            outcome (try (http/get (str "https://127.0.0.1:" port "/get")
                                   {:insecure? true :socket-timeout 1500})
                         :returned
                         (catch Throwable e (class e)))
            elapsed (- (System/currentTimeMillis) t0)]
        (is (= java.net.SocketTimeoutException outcome)
            "a silent https peer must surface as a read timeout, not park the thread")
        (is (< elapsed 10000)
            (str "should give up near the 1500ms timeout, took " elapsed "ms")))
      (finally (reset! (:running srv) false) (net/close (:fd srv))))))

(deftest plain-http-still-honours-socket-timeout
  (let [port 18080
        srv (srv/start-plain port)]
    (try
      (is (= 200 (:status (http/get (str "http://127.0.0.1:" port "/get")
                                    {:socket-timeout 5000}))))
      (finally (srv/stop srv)))))

;; --- which OpenSSL wins the symbols -----------------------------------------
;; Chez resolves foreign symbols most-recently-loaded-first and defcfn resolves
;; when the def runs, so this can only be tested across a process boundary: the
;; damage is done at namespace-load time. In-process the bindings in jolt.http.tls
;; have already resolved correctly and no amount of later loading disturbs them.
;;
;; jolt.nrepl is the trigger in practice — it calls (ffi/load-library) with no
;; argument at ns load to bind sockets, which loads the running process's own
;; symbols. On macOS the process image transitively links LibreSSL, so without
;; the defensive load in jolt.http.tls the SSL_* symbols come from a mix of two
;; implementations and the first call faults with "invalid memory reference".

(defn- https-in-subprocess [requires]
  ;; p/process takes the command vector first and the options map second.
  (let [expr (str "(require " requires " '[jolt.http-client :as http])"
                  "(println :status (:status (http/get \"https://example.com\""
                  " {:socket-timeout 20000})))")
        proc (p/process ["jolt" "-e" expr] {:out :string :err :string})
        done (deref proc 120000 ::timeout)]
    (if (= ::timeout done)
      (do (try (p/destroy-tree proc) (catch Throwable _ nil))
          {:out "" :err "subprocess timed out"})
      {:exit (:exit done) :out (str (:out done)) :err (str (:err done))})))

(deftest tls-survives-nrepl-loading-first
  (let [{:keys [out err]} (https-in-subprocess "'[jolt.nrepl]")]
    (is (str/includes? out ":status 200")
        (str "https must work with jolt.nrepl loaded before it. out=" out " err=" err))
    (is (not (str/includes? err "invalid memory reference"))
        "an SSL_* symbol mix faults rather than failing cleanly")))

(deftest openssl-is-pinned-not-libressl
  ;; The concrete symptom to guard: macOS resolving to /usr/lib's LibreSSL. Both
  ;; entries must be non-nil, otherwise nothing was loaded and the process's own
  ;; symbols are all that is left.
  (let [{:keys [crypto ssl]} tls/loaded-openssl]
    (is (some? crypto) "libcrypto must be loaded by jolt.http.tls itself")
    (is (some? ssl) "libssl must be loaded by jolt.http.tls itself")))

(deftest windows-store-load-leaves-no-error-behind
  ;; On Windows the platform CAs come from the system store, not from the
  ;; build's OPENSSLDIR, which only exists where that OpenSSL was built. Forced
  ;; on here, the store URI fails to open, and that failure must not stay on
  ;; the thread's error queue: SSL_get_error reads it, and the next handshake
  ;; would report SSL_ERROR_SSL however well it went.
  (with-redefs [tls/windows? true]
    (let [ctx (tls/build-client-ctx false nil)]
      (is (some? ctx))
      (is (zero? (tls/c-ERR-peek-error)) "the store load's errors are cleared")
      (tls/c-SSL-CTX-free ctx))))

;; --- a peer that trickles rather than stalls --------------------------------
;; SO_RCVTIMEO bounds inactivity, not total duration, so a peer sending one byte
;; every few seconds resets the read timer forever and the request never
;; returns. Measured before the fix: a 3000ms :socket-timeout against a
;; one-byte-per-second server ran past two minutes and was still going. That
;; leaks a socket and a parked thread per attempt, since nothing unwinds.

(defn- start-trickling-tls [port]
  (let [fd (srv/listen-socket port)
        running? (atom true)]
    (future
      (loop []
        (let [raw (srv/accept-raw fd)]
          (when @running?
            (when-not (neg? raw)
              (future
                (try
                  (let [st (tls/tls-wrap-server raw cert key)
                        write (jolt.host/ref-get st :write)]
                    ((jolt.host/ref-get st :read) st nil)
                    ;; Valid headers promising a body that never finishes...
                    (write st (byte-array (map int "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")))
                    ;; ...then one byte at a time, forever.
                    (while @running?
                      (write st (byte-array [(int \x)]))
                      (Thread/sleep 200)))
                  (catch Throwable _ nil))))
            (recur)))))
    {:fd fd :running running?}))

(deftest a-trickling-peer-is-bounded-by-the-total-deadline
  (let [port 18445
        srv (start-trickling-tls port)]
    (try
      (platform/set-max-response-ms! 4000)
      (let [t0 (System/currentTimeMillis)
            outcome (try (http/get (str "https://127.0.0.1:" port "/")
                                   {:insecure? true :socket-timeout 30000})
                         :returned
                         (catch Throwable e (class e)))
            elapsed (- (System/currentTimeMillis) t0)]
        (is (= java.net.SocketTimeoutException outcome)
            "a peer that keeps the read timer alive must still hit a total bound")
        (is (< elapsed 20000)
            (str "should give up near the 4000ms cap, took " elapsed "ms")))
      (finally
        (platform/set-max-response-ms! nil)
        (reset! (:running srv) false)
        (net/close (:fd srv))))))

(deftest no-cap-by-default
  ;; The historical behaviour is unbounded, and a cap applies process-wide, so a
  ;; library that quietly imposed one would change every consumer.
  (let [port 18446
        srv (srv/start-plain port)]
    (try
      (platform/set-max-response-ms! nil)
      (is (= 200 (:status (http/get (str "http://127.0.0.1:" port "/get")))))
      (finally (srv/stop srv)))))

;; --- :conn-timeout bounds the connect itself ---------------------------------
;; A connect to a blackholed address hangs in kernel SYN retries (~75s on macOS,
;; ~130s on Linux) with no read timeout able to interrupt it. 10.255.255.1 is
;; silently dropped by typical gateways, so before the fix this request parked
;; the thread for minutes; with :conn-timeout the non-blocking connect + poll
;; must give up in about the requested time and surface as a ConnectException.
(deftest conn-timeout-bounds-connect
  (let [t0 (System/currentTimeMillis)
        outcome (try
                  (http/get "http://10.255.255.1:81/" {:conn-timeout 500
                                                        :socket-timeout 1000})
                  :ok
                  (catch Throwable _ :threw))
        elapsed (- (System/currentTimeMillis) t0)]
    (is (= :threw outcome) "a blackholed address must fail rather than return")
    (is (< elapsed 10000)
        (str "connect must give up near the 500ms timeout, took " elapsed "ms"))))

;; getaddrinfo hands back every address for a name and connect walks them until
;; one answers. "localhost" resolves to ::1 and 127.0.0.1 on both macOS and the
;; CI runners, usually ::1 first, and the test server binds AF_INET only — so
;; the first address is refused and the request only works if the walk continues
;; to the second. Setting :conn-timeout puts that walk on the non-blocking
;; connect + poll path, which is the part that has to keep the loop going: a
;; per-address failure means "try the next one", never "give up on the host".
(deftest conn-timeout-still-walks-every-address
  (let [port 18447
        srv (srv/start-plain port)]
    (try
      (is (= 200 (:status (http/get (str "http://localhost:" port "/get")
                                    {:conn-timeout 2000 :socket-timeout 5000})))
          "a refused first address must not abort the whole connect")
      (finally (srv/stop srv)))))

;; --- a peer that resets: recv must not masquerade as a timeout ---------------
;; recv-bytes mapped EVERY negative recv to SocketTimeoutException("Read timed
;; out"). A peer that closes without reading what the client sent makes the
;; kernel answer the next recv with ECONNRESET, and reporting that as a read
;; timeout — with no timeout configured — is exactly what the self-signed-ssl-get
;; flake printed: "expected throw of javax.net.ssl.SSLException but got
;; java.net.SocketTimeoutException". The message misdirects debugging to
;; SO_RCVTIMEO, which was never set.

(defn- start-resetting-server [port]
  (let [fd (srv/listen-socket port)
        running? (atom true)]
    (future
      (loop []
        (let [raw (srv/accept-raw fd)]
          (when @running?
            (when-not (neg? raw)
              ;; give the client's bytes time to queue, then close UNREAD: the
              ;; close carries pending inbound data, so the kernel sends RST
              (future (try (Thread/sleep 100) (net/close raw) (catch Throwable _ nil))))
            (recur)))))
    {:fd fd :running running?}))

(deftest recv-classifies-reset-not-timeout
  (let [port 18448
        srv (start-resetting-server port)]
    (try
      (let [fd (net/connect "127.0.0.1" port nil)]
        (net/send-bytes fd (.getBytes "hello"))
        (let [e (try (net/recv-bytes fd) nil (catch Throwable e e))]
          (is (some? e) "a reset connection must throw, not return")
          (is (str/includes? (str (class e)) "SocketException")
              (str "ECONNRESET is a socket error, got " (class e)))
          (is (re-find #"[Rr]eset" (or (ex-message e) ""))
              (str "message must name the reset, got " (pr-str (ex-message e))))))
      (finally (reset! (:running srv) false) (net/close (:fd srv))))))

(deftest tls-handshake-transport-failure-is-ssl-exception
  ;; JVM parity: a transport failure during the TLS handshake surfaces as
  ;; SSLException, the way javax.net.ssl reports "Remote host terminated the
  ;; handshake". The raw SocketTimeoutException/SocketException of the transport
  ;; used to escape tls-connect untouched, so a mid-handshake reset read as a
  ;; read timeout to every caller — including clj-http-lite's
  ;; (is (thrown? SSLException ...)) in self-signed-ssl-get.
  (let [port 18449
        srv (start-resetting-server port)]
    (try
      (let [e (try (tls/tls-connect "127.0.0.1" port false) nil
                   (catch Throwable e e))]
        (is (some? e))
        (is (str/includes? (str (class e)) "SSLException")
            (str "a transport failure inside the handshake is an SSLException, got "
                 (class e)))
        (is (not (str/includes? (str (class e)) "SocketTimeoutException"))
            "the transport's own exception class must not leak through"))
      (finally (reset! (:running srv) false) (net/close (:fd srv))))))

;; --- a plain peer that accepts and never answers ---------------------------
;; What a cancelled provider call is parked on. Until reads were sliced, the
;; only way out was the socket timeout: a thread interrupted while parked in
;; recv ran the whole SO_RCVTIMEO before it noticed.

(defn- start-stalling-plain [port]
  (let [fd (srv/listen-socket port)
        running? (atom true)
        held (atom [])]
    (future
      (loop []
        (let [raw (srv/accept-raw fd)]
          (when @running?
            (when-not (neg? raw) (swap! held conj raw))
            (recur)))))
    {:fd fd :port port :running running? :held held}))

(deftest an-interrupt-unblocks-a-parked-read
  ;; jolt's Thread.interrupt does not reach a thread inside a blocking
  ;; syscall, so recv-bytes waits in interrupt-slice-ms slices and checks the
  ;; flag between them. A cancelled request comes back within one slice, as
  ;; an InterruptedException, with 10 s of socket timeout still to run.
  (let [port 18081
        srv (start-stalling-plain port)]
    (try
      (let [outcome (promise)
            t (Thread. (fn []
                         (let [t0 (System/currentTimeMillis)]
                           (deliver outcome
                                    (try (http/get (str "http://127.0.0.1:" port "/get")
                                                   {:socket-timeout 10000})
                                         [:returned 0]
                                         (catch Throwable e
                                           [(class e) (- (System/currentTimeMillis) t0)]))))))]
        (.start t)
        (Thread/sleep 300)
        (.interrupt t)
        (let [[cls elapsed] (deref outcome 5000 [:still-parked nil])]
          (is (= java.lang.InterruptedException cls)
              (str "the read came back as an interrupt, not a socket timeout: " cls))
          (is (and elapsed (< elapsed 2000))
              (str "within a slice of the interrupt, not the 10 s timeout; took " elapsed "ms"))))
      (finally (reset! (:running srv) false) (net/close (:fd srv))))))

(deftest a-sliced-read-still-honours-the-socket-timeout
  (let [port 18082
        srv (start-stalling-plain port)]
    (try
      (let [t0 (System/currentTimeMillis)
            outcome (try (http/get (str "http://127.0.0.1:" port "/get")
                                   {:socket-timeout 800})
                          :returned
                          (catch Throwable e (class e)))
            elapsed (- (System/currentTimeMillis) t0)]
        (is (= java.net.SocketTimeoutException outcome)
            "slicing the wait does not change what a silent peer surfaces as")
        (is (< 700 elapsed 4000)
            (str "and the bound is still the socket timeout, not a slice; took " elapsed "ms")))
      (finally (reset! (:running srv) false) (net/close (:fd srv))))))

;; --- HttpRequest.timeout must not cut a body already in flight --------------
;; java.net.http's request timeout is cancelled the moment the response HEADERS
;; arrive; the JVM's ofInputStream hands the body back and an in-flight read is
;; not bounded by it, and ofString finishes a trickling body past the timeout
;; too (measured: 800ms timeout, body completing at 6s, send returns normally).
;; The shim applied it as SO_RCVTIMEO over the whole exchange, so a streamed
;; body read threw SocketTimeoutException "Read timed out" at the timeout and a
;; buffered one failed mid-body (jolt-lang/http-client#26). These regressions
;; pin the JVM behaviour for both handlers.

(defn- start-pausing-plain
  "Accepts, reads the request, sends headers promising `len` body bytes, then
  sends `pause-ms` of silence before the body — and, unless :close-after?, the
  body itself."
  [port len pause-ms]
  (let [fd (srv/listen-socket port)
        running? (atom true)
        conns (atom [])]
    (future
      (loop []
        (let [raw (srv/accept-raw fd)]
          (when @running?
            (when-not (neg? raw)
              (swap! conns conj raw)
              (future
                (try
                  (net/recv-bytes raw)            ; the request
                  (net/send-bytes raw (.getBytes (str "HTTP/1.1 200 OK\r\nContent-Length: " len "\r\n\r\n")))
                  (Thread/sleep pause-ms)
                  (when (pos? len)
                    (net/send-bytes raw (byte-array (repeat len (int \x))))
                    ;; hold the connection open, like a keep-alive server would
                    (Thread/sleep 60000))
                  (catch Throwable _ nil))))
              (recur)))))
    {:fd fd :port port :running running? :conns conns}))

(defn- jdk-request [port timeout-ms]
  (-> (java.net.http.HttpRequest/newBuilder (java.net.URI/create (str "http://127.0.0.1:" port "/")))
      (.timeout (java.time.Duration/ofMillis timeout-ms))
      (.GET)
      (.build)))

(defn- jdk-client []
  (java.net.http.HttpClient/newHttpClient))

(deftest request-timeout-does-not-cut-a-streamed-body
  ;; The repro from #26, verbatim in shape: headers arrive, the body pauses past
  ;; the timeout, and the first body read must still return once bytes arrive —
  ;; not throw SocketTimeoutException at the timeout.
  (let [port 18083
        srv (start-pausing-plain port 100 3000)]
    (try
      (let [resp (.send (jdk-client) (jdk-request port 800)
                        (java.net.http.HttpResponse$BodyHandlers/ofInputStream))
            body (.body resp)
            t0 (System/currentTimeMillis)
            outcome (try [(int (.read body)) (- (System/currentTimeMillis) t0)]
                         (catch Throwable e [(class e) (- (System/currentTimeMillis) t0)]))]
        (is (= (int \x) (first outcome))
            (str "the read must return the first body byte, got " (pr-str outcome)))
        (is (> (second outcome) 1500)
            (str "the read blocked through the pause (took " (second outcome) "ms), not cut at the 800ms timeout")))
      (finally (reset! (:running srv) false)
               (net/close (:fd srv))
               (doseq [c @(:conns srv)] (try (net/close c) (catch Throwable _ nil)))))))

(deftest request-timeout-does-not-cut-a-buffered-body
  ;; ofString over the same pausing peer: the whole body lands past the 800ms
  ;; request timeout and send still returns it.
  (let [port 18084
        srv (start-pausing-plain port 20 3000)]
    (try
      (let [t0 (System/currentTimeMillis)
            outcome (try (let [resp (.send (jdk-client) (jdk-request port 800)
                                            java.net.http.HttpResponse$BodyHandlers/ofString)]
                           [(.statusCode resp) (count (.body resp)) (- (System/currentTimeMillis) t0)])
                         (catch Throwable e [(class e) (- (System/currentTimeMillis) t0)]))]
        (is (= [200 20] (butlast outcome))
            (str "send must return the complete body past the timeout, got " (pr-str outcome)))
        (is (> (last outcome) 1500)
            (str "send blocked through the pause (took " (last outcome) "ms)")))
      (finally (reset! (:running srv) false)
               (net/close (:fd srv))
               (doseq [c @(:conns srv)] (try (net/close c) (catch Throwable _ nil)))))))

(deftest request-timeout-still-bounds-the-headers-phase
  ;; Alignment is not "no timeout": a peer that never sends headers must still
  ;; fail at the request timeout, exactly as java.net.http throws
  ;; HttpTimeoutException there.
  (let [port 18085
        srv (start-stalling-plain port)]
    (try
      (let [t0 (System/currentTimeMillis)
            outcome (try (.send (jdk-client) (jdk-request port 800)
                                 (java.net.http.HttpResponse$BodyHandlers/ofString))
                         :returned
                         (catch Throwable e (class e)))
            elapsed (- (System/currentTimeMillis) t0)]
        (is (some? outcome))
        (is (not= :returned outcome) "a silent peer must fail, not return")
        (is (< 700 elapsed 4000)
            (str "and near the 800ms request timeout, took " elapsed "ms")))
      (finally (reset! (:running srv) false) (net/close (:fd srv))))))

;; --- closing a stream another thread is reading -------------------------------
;; The fd went back to the OS while the reader was still polling its number, so
;; the reader ended up on whatever connection was opened next. For https the SSL
;; was freed under it as well.

(defn- start-silent
  "Accepts connections and never writes to them. `wrap` turns an accepted fd into
  the server's end."
  [port wrap]
  (let [fd (srv/listen-socket port) running? (atom true) held (atom [])]
    (future
      (loop []
        (let [raw (srv/accept-raw fd)]
          (if @running?
            (do (when-not (neg? raw)
                  (try (swap! held conj (wrap raw)) (catch Throwable _ nil)))
                (recur))
            (when-not (neg? raw) (net/close raw))))))
    {:fd fd :port port :running running? :held held}))

(defn- stop-silent! [{:keys [fd port running held]}]
  (reset! running false)
  ;; wakes the accept loop, which a closed listener does not on Linux
  (try (net/close (net/connect "127.0.0.1" port 1000)) (catch Throwable _ nil))
  (net/close fd)
  (doseq [c @held] (try (srv/conn-close c) (catch Throwable _ nil))))

(defn- outcome [f]
  (try (let [r (f)] (if (bytes? r) [:read (String. r "UTF-8")] r))
       (catch Throwable t [(str (class t)) (ex-message t)])))

(def ^:private socket-closed ["class java.net.SocketException" "Socket closed"])

(defn- close-under-a-reader
  "What a reader blocked on a stream gets when the stream is closed from here and
  `n` connections are opened straight after, each with bytes waiting on it."
  [srv https? n]
  (let [st (core/connect-stream "127.0.0.1" (:port srv) https? true 0 5000)
        reading (promise)
        got (future (deliver reading true) (outcome #(core/s-read st nil)))
        others (atom [])]
    (try
      @reading
      (Thread/sleep 300)
      (core/s-close st)
      (dotimes [_ n]
        (let [before (count @(:held srv))]
          (swap! others conj (net/connect "127.0.0.1" (:port srv) 5000))
          (when-not https?
            (loop [i 0]
              (when (and (= before (count @(:held srv))) (< i 200)) (Thread/sleep 5) (recur (inc i))))
            (srv/conn-write (peek @(:held srv)) (.getBytes "not yours" "UTF-8")))))
      [(deref got 3000 :still-reading)
       (deref (future (outcome #(core/s-read st nil))) 3000 :still-reading)
       (outcome #(do (core/s-write st (.getBytes "x" "UTF-8")) :written))]
      (finally (doseq [c @others] (net/close c))))))

(deftest closing-a-stream-wakes-its-reader
  (let [srv (start-silent 18125 identity)]
    (try
      (is (= [socket-closed socket-closed socket-closed] (close-under-a-reader srv false 8)))
      (finally (stop-silent! srv)))))

(deftest closing-a-tls-stream-wakes-its-reader
  (let [srv (start-silent 18126 #(tls/tls-wrap-server % cert key))]
    (try
      (is (= [socket-closed socket-closed socket-closed] (close-under-a-reader srv true 0)))
      (finally (stop-silent! srv)))))

(deftest a-stream-is-released-after-its-last-reader-leaves
  (doseq [[https? port wrap] [[false 18127 identity]
                              [true 18128 #(tls/tls-wrap-server % cert key)]]]
    (let [srv (start-silent port wrap)
          st (core/connect-stream "127.0.0.1" port https? true 0 5000)
          sock (if (jolt.host/table? st) (jolt.host/ref-get st :sock) st)
          log (atom [])
          recv0 net/recv-bytes close0 net/close free0 tls/c-SSL-free]
      (try
        (with-redefs [net/recv-bytes (fn [fd] (try (recv0 fd)
                                                   (finally (when (= fd sock)
                                                              (Thread/sleep 100)
                                                              (swap! log conj :left)))))
                      net/close (fn [fd] (when (= fd sock) (swap! log conj :closed)) (close0 fd))
                      tls/c-SSL-free (fn [p] (when (and https? (= p (jolt.host/ref-get st :ssl)))
                                               (swap! log conj :freed))
                                       (free0 p))]
          (let [got (future (outcome #(core/s-read st nil)))]
            (Thread/sleep 300)
            (doseq [c (doall (repeatedly 4 #(future (core/s-close st))))] @c)
            (deref got 3000 nil)
            ;; one TLS read can take several recvs
            (is (= (if https? [:closed :freed] [:closed]) (drop-while #{:left} @log))
                (if https? "https" "http"))
            (is (= :left (first @log)))))
        (finally (stop-silent! srv))))))

(deftest closing-a-response-body-wakes-its-reader
  (let [srv (start-silent 18129 (fn [raw]
                                  (net/recv-bytes raw)
                                  (net/send-bytes raw (.getBytes "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" "UTF-8"))
                                  raw))
        body (:body (http/get "http://127.0.0.1:18129/" {:as :stream}))
        got (future (outcome #(.read body (byte-array 64))))]
    (try
      (Thread/sleep 300)
      (.close body)
      (is (= socket-closed (deref got 3000 :still-reading)))
      (finally (stop-silent! srv)))))
