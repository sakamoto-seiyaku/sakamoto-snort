#ifndef SAKAMOTO_TEST_API_HELPERS_H
#define SAKAMOTO_TEST_API_HELPERS_H
#define REPLY_MACRO2(message_id, body) \
  do { \
    (void) (message_id); \
    rmp = (void *) (uintptr_t) 1U; \
    body; \
  } while (0)
#define REPLY_MACRO2_ZERO(message_id, body) REPLY_MACRO2(message_id, body)
static inline void *vl_api_client_index_to_registration (uint32_t index) {
  (void) index;
  return (void *) (uintptr_t) 1U;
}
#endif
