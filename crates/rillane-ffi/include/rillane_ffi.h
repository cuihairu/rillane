/*
 * rillane_ffi.h —— RILLANE mobile C ABI (P3-4)
 *
 * For iOS (NEPacketTunnelProvider bridging header) / NDK C layer / other FFI
 * consumers; the Android Kotlin side does not go through this header (JNI
 * symbols are linked directly, see src/jni_bridge.rs).
 *
 * Memory contract (same as the module comment in crates/rillane-ffi/src/lib.rs):
 * - every char* returned by this header must be returned via rillane_ffi_free_string;
 * - last_error is cleared on read; the pointer stays valid until the next error
 *   overwrites it on the same thread;
 * - the handle returned by rillane_ffi_start can be paired with rillane_ffi_stop
 *   exactly once.
 */
#ifndef RILLANE_FFI_H
#define RILLANE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle (Rust-side FfiHandle) */
typedef struct rillane_ffi_handle rillane_ffi_handle_t;

/* Version string (process-level static, no free needed) */
const char *rillane_ffi_version(void);

/* Read and clear the most recent error on this thread; NULL when no error */
char *rillane_ffi_last_error(void);

/*
 * Start the full rillane runtime from a config YAML.
 * config_yaml points at >= config_len bytes of UTF-8 (a trailing NUL is
 * allowed and gets stripped).
 * Returns a handle on success; NULL on failure (see last_error).
 */
rillane_ffi_handle_t *rillane_ffi_start(const char *config_yaml, size_t config_len);

/*
 * Start from a config YAML + secret-reference table (RIL-044 config/secret
 * reference injection face).
 * Inside config_yaml, `${secret:<name>}` is resolved against secrets_json
 * (a JSON object whose values are all strings): single-pass, non-recursive
 * (substituted values are not rescanned), fail-closed — a missing reference
 * [secret.ref.missing], a malformed reference [secret.ref.malformed], an
 * invalid table [secret.map.invalid], or a table carrying unused keys
 * [secret.map.unused] all return NULL.
 * Both pointer pairs follow the rillane_ffi_start convention (>= len bytes
 * UTF-8, trailing NUL allowed).
 */
rillane_ffi_handle_t *rillane_ffi_start_with_secrets(const char *config_yaml, size_t config_len,
                                                     const char *secrets_json, size_t secrets_len);

/*
 * Tell the core that the underlying network changed (RIL-044 "network change"
 * face): flush the DNS cache (answers cached from the old network must not be
 * reused after a switch); DNS absent/disabled = honest no-op, still 0.
 * Safe to call repeatedly (idempotent). In-flight forwarded flows are not torn
 * down (session draining belongs to the RIL-022/023 consumer-side boundary).
 * 0 on success / -1 invalid handle (see last_error).
 */
int32_t rillane_ffi_network_changed(const rillane_ffi_handle_t *handle);

/* Stop and release the handle (the TUN thread finishes first; the handle dangles afterwards). 0 on success / -1 on failure */
int32_t rillane_ffi_stop(rillane_ffi_handle_t *handle);

/* Running state: 1 running / 0 stopped / -1 invalid handle */
int32_t rillane_ffi_is_running(const rillane_ffi_handle_t *handle);

/* Runtime stats JSON (same field shape as the rillaned control plane /stats); caller frees via free_string */
char *rillane_ffi_stats_json(const rillane_ffi_handle_t *handle);

/*
 * Query face (RIL-150) — same field shape as the rillaned control plane
 * (schema_version=1); all return NULL when the handle is invalid (see
 * last_error), on success return a JSON string that must be returned via
 * rillane_ffi_free_string.
 */

/* Routing summary: mode/default_node/global_node/direct_node/groups/rules_count */
char *rillane_ffi_routing_json(const rillane_ffi_handle_t *handle);

/* Nodes: per-group live quality + egress nodes (name/type, no credentials) + subscription sources */
char *rillane_ffi_nodes_json(const rillane_ffi_handle_t *handle);

/* DNS stats (same shape as /dns/stats; network.dns absent = enabled:false zero value) */
char *rillane_ffi_dns_stats_json(const rillane_ffi_handle_t *handle);

/* DNS resolver shape (same shape as /dns/resolvers; block absent = enabled:false empty form) */
char *rillane_ffi_dns_resolvers_json(const rillane_ffi_handle_t *handle);

/*
 * Paged active/recent connections (same envelope shape as /trace/flows).
 * limit=0 is rejected explicitly — returns a non-NULL envelope
 * `{"schema_version":1,"error":"query.page.invalid"}`.
 */
char *rillane_ffi_flows_json(const rillane_ffi_handle_t *handle, size_t offset, size_t limit);

/* Single flow detail (same shape as /trace/flow; unknown/invalid ID = found:false + stable code + counters) */
char *rillane_ffi_flow_json(const rillane_ffi_handle_t *handle, const char *flow_id);

/*
 * Bounded diagnostic IPC (RIL-044 part four): the host starts/stops it
 * explicitly; the process listens on nothing by default.
 * start brings up a read-only diagnostic bridge on a host-chosen UDS path —
 * line-frame protocol (one request per line), read-only verb whitelist
 * (stats/routing/nodes/dns_stats/dns_resolvers/flows), bidirectional length
 * caps, one request per connection; byte-for-byte the same shape as the C
 * query face. Duplicate path/bad path/bind failure/empty path = -1 (stable
 * codes in last_error). stop when not running returns -1
 * (ipc.stop.already_stopped); stopping the handle tears the bridge down
 * automatically.
 */
int32_t rillane_ffi_diagnostic_ipc_start(const rillane_ffi_handle_t *handle, const char *path);
int32_t rillane_ffi_diagnostic_ipc_stop(void);

/*
 * Attach a TUN fd and start the minimal data path (ICMP echo rotation).
 * fd ownership moves into this layer (the caller must not close it again
 * after detach); re-attaching stops the old one first, then starts the new.
 * 0 on success / -1 on failure.
 */
int32_t rillane_ffi_tun_start(rillane_ffi_handle_t *handle, int32_t fd);

/* Stop the TUN thread (the fd is closed as the thread winds down); returns 0 even when nothing is attached (idempotent) */
int32_t rillane_ffi_tun_stop(rillane_ffi_handle_t *handle);

/*
 * Subscription parse preview (RIL-164, static — no handle): parses a payload
 * (Clash YAML / bare URI list / Base64-wrapped list) into the egress-node
 * preview envelope. Errors are expected user input (garbage paste / strict
 * loss list) and land inside the envelope as "error" + "message"; NULL +
 * last_error is reserved for ABI-level failures (NULL / invalid UTF-8).
 */
char *rillane_ffi_subscription_nodes_json(const char *content, size_t len);

/*
 * Subscription import persistence (RIL-164, static — no handle): converts a
 * payload into the runtime config document (YAML) the import would install.
 * Same input shape as the preview verb, but this is a write face: every
 * rejection (garbage paste / strict loss list / unavailable runtime / a
 * document that fails to load back) returns NULL + last_error, and the returned
 * YAML is round-trip-validated against the same parse face rillane_ffi_start
 * uses. NULL + last_error is reserved for ABI-level failures too (NULL /
 * invalid UTF-8); the result must be returned via rillane_ffi_free_string.
 */
char *rillane_ffi_subscription_config_yaml(const char *content, size_t len);

/*
 * On-demand node latency probe (RIL-164): measures one HTTP HEAD round trip
 * through each configured egress to `target` ("host:port"), the same
 * measurement the scheduled url-test round performs but not gated on a
 * `url_test` block. `timeout_ms` 0 = the url-test default (5000ms); the probe
 * path is /generate_204. An unparseable target is reported inside the envelope
 * as "probe.target.invalid" per node, never NULL; an unavailable probe handle
 * reports "probe.unavailable" rather than a fabricated 0ms. NULL + last_error
 * is reserved for ABI-level failures (NULL handle/target, invalid UTF-8).
 * The result must be returned via rillane_ffi_free_string.
 */
char *rillane_ffi_probe_nodes_json(
    rillane_ffi_handle_t *handle,
    const char *target,
    size_t target_len,
    uint32_t timeout_ms);

/* Free a string returned by this header; NULL tolerated */
void rillane_ffi_free_string(char *s);

#ifdef __cplusplus
}
#endif

#endif /* RILLANE_FFI_H */
