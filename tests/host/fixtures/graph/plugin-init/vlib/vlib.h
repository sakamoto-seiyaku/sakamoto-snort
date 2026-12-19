#ifndef SAKAMOTO_TEST_VLIB_H
#define SAKAMOTO_TEST_VLIB_H
#include <stdint.h>
#include <stdarg.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t i32;
typedef struct { u32 thread_index; } vlib_main_t;
typedef double f64;
typedef unsigned long uword;
typedef struct { int unused; } vlib_node_runtime_t;
typedef struct { int unused; } vlib_frame_t;
typedef struct { uword (*function)(vlib_main_t *, vlib_node_runtime_t *, vlib_frame_t *); int type; const char *name; unsigned process_log2_n_stack_bytes; u32 index; } vlib_node_registration_t;
#define VLIB_NODE_TYPE_PROCESS 1
#define VLIB_REGISTER_NODE(name) vlib_node_registration_t name
#define VLIB_WORKER_INIT_FUNCTION(fn) clib_error_t *(*test_worker_init)(vlib_main_t *) = fn
#define clib_atomic_fetch_or(p, v) __atomic_fetch_or(p, v, __ATOMIC_RELAXED)
#define clib_atomic_load_acq_n(p) __atomic_load_n(p, __ATOMIC_ACQUIRE)
static inline f64 vlib_time_now(vlib_main_t *vm) { (void)vm; return 0; }
static inline void vlib_process_wait_for_event_or_clock(vlib_main_t *vm, f64 t) { (void)vm; (void)t; }
static inline void vlib_process_signal_event(vlib_main_t *vm, uword node, uword type, uword data) { (void)vm; (void)node; (void)type; (void)data; }
static inline void vlib_process_wait_for_event(vlib_main_t *vm) { (void)vm; }
static inline uword vlib_process_get_events(vlib_main_t *vm, uword **data) { (void)vm; (void)data; return 1; }
static inline void vlib_worker_thread_barrier_sync(vlib_main_t *vm) { (void)vm; }
static inline void vlib_worker_thread_barrier_release(vlib_main_t *vm) { (void)vm; }
typedef struct { int unused; } vlib_buffer_t;
typedef struct { const char *message; } clib_error_t;
typedef struct { int unused; } unformat_input_t;
#define UNFORMAT_END_OF_INPUT 0
static inline int unformat_check_input(unformat_input_t *input) { (void) input; return 0; }
typedef struct vlib_cli_command vlib_cli_command_t;
struct vlib_cli_command {
  const char *path;
  const char *short_help;
  clib_error_t *(*function)(vlib_main_t *, unformat_input_t *, vlib_cli_command_t *);
};
#define VLIB_CLI_COMMAND(name, storage) storage vlib_cli_command_t name __attribute__((used))
static inline void vlib_cli_output(vlib_main_t *vm, const char *format, ...) {
  (void) vm; (void) format;
}
static inline void clib_warning(const char *format, ...) { (void) format; }
extern clib_error_t sakamoto_test_error;
static inline clib_error_t *
sakamoto_test_error_return (int ignored, const char *format, ...)
{
  (void) ignored;
  (void) format;
  sakamoto_test_error.message = "message-id-table unavailable";
  return &sakamoto_test_error;
}
#define clib_error_return(...) sakamoto_test_error_return (__VA_ARGS__)
#define clib_memset memset
#define clib_memcpy memcpy
#define clib_host_to_net_u32(value) (value)
#define clib_net_to_host_u32(value) (value)
#define clib_host_to_net_u16(value) (value)
#define clib_host_to_net_u64 value_identity_u64
#define clib_net_to_host_u64 value_identity_u64
static inline u64 value_identity_u64 (u64 value) { return value; }
typedef struct { const char **runs_after; } vlib_init_function_config_t;
#define VLIB_INITS(...) ((const char *[]){ __VA_ARGS__, NULL })
#define VLIB_INIT_FUNCTION(fn) \
  clib_error_t *(*sakamoto_test_init)(vlib_main_t *) = fn; \
  static const vlib_init_function_config_t sakamoto_test_init_cfg_##fn
#endif
