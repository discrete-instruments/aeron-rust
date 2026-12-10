#ifndef AERON_SELECTOR_H
#define AERON_SELECTOR_H

#include <stdint.h>
#include <stddef.h>
#include "aeron_selector_version.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aeron_selector_stct aeron_selector_t;

const char *aeron_selector_version_text(void);
uint8_t aeron_selector_version_major(void);
uint8_t aeron_selector_version_minor(void);
uint8_t aeron_selector_version_patch(void);

/* Connect a 1:1 selector instance to an Aeron client handle (pass pointer to aeron_client::Aeron).
 * The returned selector has strict creator-thread affinity; all subsequent calls including
 * aeron_selector_close() must execute on the thread that created it.
 */
int aeron_selector_connect_raw(
    aeron_selector_t **out_selector,
    const void *aeron_handle,
    const char *daemon_addr);

int aeron_selector_register_subscription_raw(
    aeron_selector_t *selector,
    const void *subscription_handle,
    const char *resolved_channel_override);

int aeron_selector_register_subscription_by_id(
    aeron_selector_t *selector,
    int64_t registration_id,
    int32_t stream_id,
    const char *channel);

int aeron_selector_unregister_subscription(
    aeron_selector_t *selector,
    const void *subscription_handle);

int aeron_selector_unregister_subscription_raw(
    aeron_selector_t *selector,
    int64_t registration_id);

/* Blocks up to timeout_ns waiting for subscription readiness.
 * Returns >= 0 ready count on success, or -1 on error (check aeron_selector_errmsg).
 */
int64_t aeron_selector_await_ready(aeron_selector_t *selector, uint64_t timeout_ns);

/* Returns cached ready subscription count (0 if empty or on error; inspect aeron_selector_errmsg()). */
size_t aeron_selector_ready_count(const aeron_selector_t *selector);
int64_t aeron_selector_ready_id_at(const aeron_selector_t *selector, size_t index);
int aeron_selector_ready_id_at_out(const aeron_selector_t *selector, size_t index, int64_t *out_id);

/* Closes and frees `selector`.
 * Returns 0 on success, -1 if not closed/freed (e.g., WrongThread/unaligned; caller retains handle),
 * or -2 if Drop panicked after consuming/freeing the handle (do not call again).
 */
int aeron_selector_close(aeron_selector_t *selector);

/* Returns a thread-local NUL-terminated error string valid until the next selector FFI
 * call on the calling thread or until that thread exits.
 */
const char *aeron_selector_errmsg(void);

#ifdef __cplusplus
}
#endif

#endif
