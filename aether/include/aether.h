/*
 * Aether Core C-ABI Header (libaether - SDK v2)
 *
 * Memory ownership:
 *   Every function returning `char *` allocates a NUL-terminated UTF-8 JSON string.
 *   Callers MUST release every non-NULL return value via `aether_string_free()`.
 *
 * Callback lifetimes & thread-safety:
 *   Callbacks may be invoked from Tokio worker threads. String arguments passed
 *   to callbacks are borrowed and valid only during the callback call.
 *   Calling `aether_instance_free()` stops the instance and clears its callbacks.
 *
 * Multi-instance isolation:
 *   Each handle created via `aether_instance_new()` runs inside its own isolated
 *   `InstanceContext` (settings, storage.data_dir, egress mark/interface/protect_fd,
 *   live stats, routing, DNS overrides, network/power notifications, and push events).
 */
#ifndef AETHER_H
#define AETHER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Per-instance socket-protection callback with opaque user_data: return 0 on success (VpnService.protect). */
typedef int32_t (*aether_instance_protect_fd_cb)(void *user_data, int32_t fd);

/* Per-instance structured JSON event callback (state_changed, endpoint, exit_colo, scan_progress, network_state, power_state, error). */
typedef void (*aether_event_cb)(void *user_data, const char *event_json);

/* Process-wide log callback. level: 1=error, 2=warn, 3=info, 4=debug, 5=trace. */
typedef void (*aether_log_cb)(void *user_data, int32_t level, const char *target, const char *message);

/* Legacy global socket-protection callback: return 0 on success. */
typedef int32_t (*aether_protect_fd_cb)(int32_t fd);

/* =========================================================================
 * SDK v2 (Recommended for all Android / iOS / Flutter / Desktop clients)
 * ========================================================================= */
char *aether_version(void);
uint32_t aether_schema_version(void);
void aether_string_free(char *raw);

char *aether_set_log_cb(aether_log_cb cb, void *user_data, int32_t max_level);
char *aether_config_validate(const char *config_json);

char *aether_instance_new(const char *config_json);
char *aether_instance_update_config(uint64_t id, const char *partial_json);
char *aether_instance_set_protect_fd_cb(uint64_t id, aether_instance_protect_fd_cb cb, void *user_data);
char *aether_instance_set_event_cb(uint64_t id, aether_event_cb cb, void *user_data);
char *aether_instance_start(uint64_t id);
char *aether_instance_stop(uint64_t id);
char *aether_instance_stats(uint64_t id);
char *aether_instance_notify_network_changed(uint64_t id, const char *dns_csv);
char *aether_instance_notify_power_state(uint64_t id, int32_t is_idle);
char *aether_instance_free(uint64_t id);

/* =========================================================================
 * Legacy v1 C-ABI (Deprecated for new clients; kept for existing callers)
 * ========================================================================= */
void aether_register_protect_fd_cb(aether_protect_fd_cb cb);

char *aether_job_poll(uint64_t id);
char *aether_job_cancel(uint64_t id);
char *aether_job_free(uint64_t id);

char *aether_identity_open(const char *payload_json);
char *aether_identity_summary(uint64_t id);
char *aether_identity_free(uint64_t id);

char *aether_scan_start(uint64_t identity, const char *payload_json);
char *aether_verify_start(uint64_t identity, const char *payload_json);
char *aether_tunnel_start(uint64_t identity, const char *payload_json);
char *aether_core_start(const char *arguments_json);

char *aether_team_sign_in(const char *payload_json);
char *aether_team_code_request(const char *payload_json);
char *aether_team_code_resend(uint64_t session);
char *aether_team_code_submit(uint64_t session, const char *code);
char *aether_team_session_free(uint64_t id);
char *aether_team_token_set(const char *token);
char *aether_team_token_clear(void);

char *aether_stats_snapshot(void);
char *aether_profile_apply(const char *payload);
char *aether_reload(void);

#ifdef __cplusplus
}
#endif

#endif /* AETHER_H */
