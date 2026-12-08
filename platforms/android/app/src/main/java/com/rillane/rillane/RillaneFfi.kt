package com.rillane.rillane

/**
 * JNI bridge (Rust side: crates/rillane-ffi/src/jni_bridge.rs, symbols
 * Java_com_rillane_rillane_RillaneFfi_*). The handle is carried as a Long
 * pointer; 0 = invalid/failed.
 */
object RillaneFfi {
    init {
        System.loadLibrary("rillane_ffi")
    }

    /** Version string (process-level static) */
    external fun version(): String

    /** Most recent error on this thread (cleared on read; null when no error) */
    external fun lastError(): String?

    /** Start the full runtime from a config YAML; returns a handle, 0 = failed (see lastError) */
    external fun start(configYaml: String): Long

    /**
     * Start from a config YAML + secret-reference table (RIL-044): inside the
     * YAML, `${secret:name}` is resolved against secretsJson (a JSON object
     * whose values are all strings) — single-pass, non-recursive (substituted
     * values are not rescanned); missing/malformed references or an invalid
     * table fail closed (stable codes secret.ref.* / secret.map.*); secret
     * values never enter logs or the query face. Returns a handle, 0 = failed
     * (see lastError).
     */
    external fun startWithSecrets(configYaml: String, secretsJson: String): Long

    /**
     * Tell the core that the underlying network changed (RIL-044): flush the
     * DNS cache (answers cached from the old network are not reused after a
     * switch); DNS absent/disabled = honest no-op, still 0. Safe to call
     * repeatedly (idempotent); in-flight flows are not torn down (draining
     * belongs to the consumer-side boundary). 0 on success / -1 invalid handle.
     */
    external fun networkChanged(handle: Long): Int

    /** Stop and release the handle (the handle must not be reused afterwards). 0 on success / -1 on failure */
    external fun stop(handle: Long): Int

    /** Running state: 1 running / 0 stopped / -1 invalid handle */
    external fun isRunning(handle: Long): Int

    /** Runtime stats JSON (same field shape as the rillaned control plane /stats); null = invalid handle */
    external fun statsJson(handle: Long): String?

    // RIL-150 query face: same field shape as the rillaned control plane
    // (schema_version=1); null everywhere = invalid handle (see lastError).

    /** Routing summary JSON (mode/default_node/global_node/direct_node/groups/rules_count) */
    external fun routingJson(handle: Long): String?

    /** Nodes JSON (per-group live quality + egress node name/type + subscription sources) */
    external fun nodesJson(handle: Long): String?

    /** DNS stats JSON (same shape as /dns/stats; network.dns absent = enabled:false) */
    external fun dnsStatsJson(handle: Long): String?

    /** DNS resolver JSON (same shape as /dns/resolvers; block absent = enabled:false empty form) */
    external fun dnsResolversJson(handle: Long): String?

    /** Paged active/recent connections JSON (same envelope as /trace/flows; limit=0 → error envelope) */
    external fun flowsJson(handle: Long, offset: Long, limit: Long): String?

    /** Single flow detail JSON (same shape as /trace/flow; unknown/invalid ID = found:false + stable code) */
    external fun flowJson(handle: Long, flowId: String): String?

    /**
     * Bounded diagnostic IPC (RIL-044 part four): brings up a read-only
     * diagnostic bridge on a host-chosen UDS path — the process listens on
     * nothing by default, and nothing listens before this call. Line frames
     * (one request per line), read-only verb whitelist
     * (stats/routing/nodes/dns_stats/dns_resolvers/flows), bidirectional
     * length caps, one request per connection; byte-for-byte the same shape as
     * the C query face. Duplicate path/empty path/bad path/bind failure = -1
     * (see lastError, stable codes ipc.start.*). 0 on success.
     */
    external fun diagnosticIpcStart(handle: Long, path: String): Int

    /** Stop the diagnostic bridge (idempotent; returns -1 + ipc.stop.already_stopped when not running) */
    external fun diagnosticIpcStop(): Int

    /** Attach a TUN fd (ownership moves to Rust; passed in after Java-side detachFd). 0 on success / -1 on failure */
    external fun tunStart(handle: Long, fd: Int): Int

    /** Stop the TUN thread (idempotent). 0 on success / -1 on failure */
    external fun tunStop(handle: Long): Int

    /**
     * Subscription parse preview (RIL-164, static — no handle): parses a payload
     * (Clash YAML / bare URI list / Base64-wrapped list) into the egress-node
     * preview envelope `{schema_version, detected, node_count, egress:[{name,type}],
     * error, message}`. Parse failures are expected user input, so they land inside
     * the envelope (`error:"subscription.parse.failed"`), never NULL; NULL is
     * reserved for ABI-level faults (see lastError).
     */
    external fun subscriptionNodesJson(content: String): String?

    /**
     * Converts a subscription payload (same input shape as
     * [subscriptionNodesJson]) into the runtime config document (YAML) that the
     * import would install. Every rejection — garbage paste, strict loss list,
     * unavailable runtime, or a document that fails to load back — returns null
     * with [lastError] set, so callers never persist bytes the runtime cannot
     * start from. Nullable is an ABI-level contract, not an expected user-input
     * outcome (parse failures are reported by the preview verb's envelope).
     */
    external fun subscriptionConfigYaml(content: String): String?

    /**
     * On-demand node latency probe (RIL-164): runs one serial probe round over
     * the current egress node list against `target` (`host:port`, parsed with
     * the same rules as the scheduled url-test health round) on the url-test
     * probe path (`/generate_204`). Returns the envelope
     * `{schema_version, target, path, timeout_ms, node_count, ok_count,
     * results:[{name, ok, rtt_ms, error}]}`; each outcome also updates the
     * health/latency tables the nodes face already renders. `timeoutMs == 0`
     * falls back to the url-test default (5000ms). An unparseable target
     * reports `probe.target.invalid` per node inside the envelope and dials
     * nothing; without an injected probe handler every node reports
     * `probe.unavailable` — never a fabricated 0ms. NULL is reserved for
     * ABI-level faults (see lastError).
     */
    external fun probeNodesJson(handle: Long, target: String, timeoutMs: Int): String?
}
