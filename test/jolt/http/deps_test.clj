(ns jolt.http.deps-test
  "The deps.edn declarations jolt reads before any of this library compiles.

  :jolt/native is per platform, and jolt.main/load-natives! reads exactly the
  key current-platform selects: a spec with no key for the running platform was
  searched for nothing at all on every jolt through 0.8.8, and on later jolts
  falls back to conventional spellings that may not be the ones a library
  ships under (zlib1.dll was the case, before java.util.zip moved into the
  runtime). Either way the library failed to load on Windows before any app
  code ran (jolt-lang/jolt#990). These tests hold the declaration to the
  platforms jolt can select, so dropping a key is a red suite rather than a
  bug report from the one platform CI does not run."
  (:require [clojure.edn :as edn]
            [clojure.test :refer [deftest is testing]]))

;; JOLT_PWD is set by CI, not by an interactive `jolt -M:test`
(defn- project-deps []
  (let [pwd (or (jolt.host/getenv "JOLT_PWD") (System/getProperty "user.dir"))]
    (edn/read-string (slurp (str pwd "/deps.edn")))))

;; every value current-platform can answer
(def ^:private platforms [:darwin :linux :windows])

(defn- native-specs []
  (remove :process (:jolt/native (project-deps))))

(deftest every-native-declares-every-platform
  ;; the process's own symbols (libc) need no per-platform key; every shared
  ;; object declared beyond that does. There is none today — libz left when
  ;; java.util.zip moved into the runtime — so this holds the rule for the next.
  (let [specs (native-specs)]
    (is (some :process (:jolt/native (project-deps))) "libc is declared as the process's own symbols")
    (doseq [spec specs, plat platforms]
      (testing (str (:name spec) " on " (name plat))
        (let [c (get spec plat)
              cands (if (string? c) [c] c)]
          (is (seq cands) (str "no " plat " candidates — load-natives! searches for nothing")))))))


(deftest tls-openssl-candidates-match-jolt-crypto
  ;; jolt.http.tls re-loads OpenSSL so its bindings resolve against one
  ;; implementation. Its candidates must be jolt-crypto's: OpenSSL 3 only
  ;; (crypto binds 3-only functions, so a 1.1 libssl here would pair with a 3
  ;; libcrypto there), never Apple's /usr/lib/libcrypto.dylib stub or a bare
  ;; unversioned dylib name dyld maps to it (it aborts the process), and a
  ;; Windows key, since a platform with no candidates loads nothing.
  (require 'jolt.http.tls)
  (let [by-plat @(resolve 'jolt.http.tls/openssl-candidates-by-platform)]
    (doseq [plat platforms, lib [:crypto :ssl]]
      (testing (str (name lib) " on " (name plat))
        (let [cands (get-in by-plat [plat lib])]
          (is (seq cands))
          (doseq [c cands]
            (is (not (re-find #"\.so\.1\.1$|^/usr/lib/|^lib(crypto|ssl)\.dylib$" c)) c)))))))
