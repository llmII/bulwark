#!/usr/bin/env janet
### test-protocol.janet — Exercise the full 20-command IPC protocol in test mode

(import ./src/protocol)

(var sock-path "/run/bulwark/bulwark.sock")

(defn connect []
  (net/connect :unix sock-path))

(defn announce [stream type &opt extra]
  (def msg (merge {:command "ANNOUNCE" :type type} (or extra {})))
  (protocol/send-message stream msg)
  (protocol/read-message stream))

(defn cmd [stream command &opt extra]
  (def msg (merge {:command command} (or extra {})))
  (protocol/send-message stream msg)
  (protocol/read-message stream))

(var pass 0)
(var fail 0)

(defn check [name expected resp]
  (if (= (get resp :status) expected)
    (do (++ pass) (printf "  PASS: %s" name))
    (do (++ fail) (eprintf "  FAIL: %s — expected %s got %j" name expected resp))))

(defn parse-args [args]
  (var i 0)
  (while (< i (length args))
    (def arg (get args i))
    (if (= arg "--socket")
      (do (++ i) (set sock-path (get args i))))
    (++ i)))

(parse-args (dyn :args))

# ---- Test 1: Basic status ----
(print "\n=== Test 1: Basic Status ===")
(let [s (connect)]
  (announce s "app")
  (check "STATUS" "OK" (cmd s "STATUS"))
  (net/close s))

# ---- Test 2: Compile (APPLY_RULESET) ----
(print "\n=== Test 2: APPLY_RULESET ===")
(let [s (connect)]
  (announce s "app")
  (def resp (cmd s "APPLY_RULESET"
              {:backend "nft"
               :ruleset "table inet filter { chain input { type filter hook input priority 0; policy drop; } }\n"
               :manifest {:sets {:@sshguard {:type "ipv4_addr" :table "inet filter"}}
                          :maps {:@dnat {:type "ipv4_addr : inet_service" :table "inet nat"}}}}))
  (check "APPLY_RULESET" "OK" resp)
  # Manifest should be stored
  (check "QUERY_MANIFEST" "OK" (cmd s "QUERY_MANIFEST"))
  (net/close s))

# ---- Test 3: APPLY_TENTATIVE + CONFIRM ----
(print "\n=== Test 3: APPLY_TENTATIVE + CONFIRM ===")
(let [s (connect)]
  (announce s "app")
  (check "APPLY_TENTATIVE" "OK"
    (cmd s "APPLY_TENTATIVE"
      {:backend "nft"
       :ruleset "table inet filter {}\n"
       :timeout 10}))
  # Status should show tentative active
  (def status (cmd s "STATUS"))
  (check "tentative-active" "OK" status)
  (when (= (get status :status) "OK")
    (if (get-in status [:data :tentative-active])
      (do (++ pass) (printf "  PASS: tentative timer active"))
      (do (++ fail) (eprintf "  FAIL: tentative timer not active"))))
  (check "CONFIRM" "OK" (cmd s "CONFIRM"))
  # Now no tentative
  (def status2 (cmd s "STATUS"))
  (when (= (get status2 :status) "OK")
    (if (not (get-in status2 [:data :tentative-active]))
      (do (++ pass) (printf "  PASS: tentative cleared"))
      (do (++ fail) (eprintf "  FAIL: tentative still active"))))
  (net/close s))

# ---- Test 4: ROLLBACK ----
(print "\n=== Test 4: ROLLBACK ===")
(let [s (connect)]
  (announce s "app")
  (cmd s "APPLY_RULESET" {:backend "nft" :ruleset "ruleset-1\n"})
  (cmd s "APPLY_RULESET" {:backend "nft" :ruleset "ruleset-2\n"})
  (check "ROLLBACK" "OK" (cmd s "ROLLBACK"))
  # Rollback twice should fail
  (check "ROLLBACK-no-snapshot" "ERROR" (cmd s "ROLLBACK"))
  (net/close s))

# ---- Test 5: SET operations with manifest ----
(print "\n=== Test 5: SET Operations ===")
(let [s (connect)]
  (announce s "app")
  # Set up manifest
  (cmd s "APPLY_RULESET"
    {:backend "nft" :ruleset "test\n"
     :manifest {:sets {:@sshguard {:type "ipv4_addr" :table "inet filter"}}}})
  (check "SET_ADD" "OK"
    (cmd s "SET_ADD" {:set "@sshguard" :elements ["10.0.0.1" "10.0.0.2"] :ttl 300}))
  (check "SET_DEL" "OK"
    (cmd s "SET_DEL" {:set "@sshguard" :elements ["10.0.0.1"]}))
  (check "SET_FLUSH" "OK"
    (cmd s "SET_FLUSH" {:set "@sshguard"}))
  (check "SET_LIST" "OK"
    (cmd s "SET_LIST" {:set "@sshguard"}))
  # Unknown set should fail
  (check "SET_ADD-unknown" "ERROR"
    (cmd s "SET_ADD" {:set "@nonexistent" :elements ["1.2.3.4"]}))
  (net/close s))

# ---- Test 6: MAP operations ----
(print "\n=== Test 6: MAP Operations ===")
(let [s (connect)]
  (announce s "app")
  (cmd s "APPLY_RULESET"
    {:backend "nft" :ruleset "test\n"
     :manifest {:maps {:@dnat {:type "ipv4_addr : inet_service" :table "inet nat"}}}})
  (check "MAP_ADD" "OK"
    (cmd s "MAP_ADD" {:map "@dnat" :entries [{:key "1.2.3.4" :value "80"}]}))
  (check "MAP_DEL" "OK"
    (cmd s "MAP_DEL" {:map "@dnat" :entries [{:key "1.2.3.4"}]}))
  (check "MAP_ADD-unknown" "ERROR"
    (cmd s "MAP_ADD" {:map "@nomap" :entries [{:key "x" :value "y"}]}))
  (net/close s))

# ---- Test 7: APPLY_INCREMENTAL ----
(print "\n=== Test 7: APPLY_INCREMENTAL ===")
(let [s (connect)]
  (announce s "app")
  (check "APPLY_INCREMENTAL" "ERROR"
    (cmd s "APPLY_INCREMENTAL"
      {:ops [{:action "add_chain" :table "inet filter" :chain "test_chain"}
             {:action "replace_chain" :table "inet filter" :chain "test_chain"
              :rules ["accept"]}]}))
  (net/close s))

# ---- Test 8: STATE_KILL ----
(print "\n=== Test 8: STATE_KILL ===")
(let [s (connect)]
  (announce s "app")
  (check "STATE_KILL" "OK"
    (cmd s "STATE_KILL" {:criteria {:src "10.0.0.1" :proto "tcp"}}))
  (net/close s))

# ---- Test 9: COUNTER_RESET + QUERY_COUNTERS ----
(print "\n=== Test 9: Counters ===")
(let [s (connect)]
  (announce s "app")
  (check "COUNTER_RESET" "OK"
    (cmd s "COUNTER_RESET" {:table "inet filter" :chain "input"}))
  (check "QUERY_COUNTERS" "OK"
    (cmd s "QUERY_COUNTERS"))
  (net/close s))

# ---- Test 10: LOG_LEVEL ----
(print "\n=== Test 10: LOG_LEVEL ===")
(let [s (connect)]
  (announce s "app")
  (check "LOG_LEVEL-info" "OK"
    (cmd s "LOG_LEVEL" {:level :warn}))
  (check "LOG_LEVEL-bad" "ERROR"
    (cmd s "LOG_LEVEL" {:level :superdebug}))
  # Reset
  (cmd s "LOG_LEVEL" {:level :trace})
  (net/close s))

# ---- Test 11: REGISTER_RESOURCES ----
(print "\n=== Test 11: REGISTER_RESOURCES ===")
(let [s (connect)]
  (announce s "discover" {:unit "host" :service "torrents" :on_disconnect "flush"})
  (check "REGISTER_RESOURCES" "OK"
    (cmd s "REGISTER_RESOURCES" {:resources ["@torrent_ports"]}))
  (net/close s))

# ---- Test 12: SUBSCRIBE ----
(print "\n=== Test 12: SUBSCRIBE ===")
(let [s (connect)]
  (announce s "app")
  (check "SUBSCRIBE" "OK"
    (cmd s "SUBSCRIBE" {:events ["tentative_expiring" "integrity_mismatch"]}))
  (net/close s))

# ---- Test 13: Unknown / Protocol errors ----
(print "\n=== Test 13: Error Handling ===")
(let [s (connect)]
  (announce s "app")
  (check "UNKNOWN-command" "ERROR"
    (cmd s "NONEXISTENT_COMMAND"))
  (check "SET_ADD-missing-args" "ERROR"
    (cmd s "SET_ADD" {:elements ["x"]}))  # missing :set
  (check "MAP_ADD-missing-args" "ERROR"
    (cmd s "MAP_ADD" {:map "@test"}))     # missing :entries
  (net/close s))

# ---- Test 14: Confirm without tentative ----
(print "\n=== Test 14: Edge Cases ===")
(let [s (connect)]
  (announce s "app")
  (check "CONFIRM-no-tentative" "ERROR" (cmd s "CONFIRM"))
  # Drain any leftover rollback so the next test is clean
  (cmd s "ROLLBACK")
  (check "ROLLBACK-no-snapshot" "ERROR" (cmd s "ROLLBACK"))
  (net/close s))

# ---- Summary ----
(printf "\n=== Results: %d passed, %d failed ===" pass fail)
(when (> fail 0) (os/exit 1))
