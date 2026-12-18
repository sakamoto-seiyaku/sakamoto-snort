#ifndef SAKAMOTO_TEST_VLIBAPI_H
#define SAKAMOTO_TEST_VLIBAPI_H
static unsigned char sakamoto_test_thread_safe[256];
static inline void *vlibapi_get_main(void) { return 0; }
static inline void vl_api_set_msg_thread_safe(void *main, unsigned id, int safe) {
  (void) main;
  if (id < 256) sakamoto_test_thread_safe[id] = (unsigned char)safe;
}
#endif
