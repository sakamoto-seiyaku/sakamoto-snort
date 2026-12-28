/* SPDX-License-Identifier: AGPL-3.0-only */

#include <jni.h>

#include "sakamoto_product_abi.h"
#include "sakamoto_product_core_ffi.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0x40
#endif

static void
status_reset (sakamoto_product_status_t *status, uint64_t generation)
{
  memset (status, 0, sizeof (*status));
  status->product_graph_tun_io_worker_index = UINT32_MAX;
  status->product_graph_vpp_main_core = UINT32_MAX;
  status->product_graph_vpp_worker0_core = UINT32_MAX;
  status->product_graph_vpp_worker1_thread_index = UINT32_MAX;
  status->product_graph_vpp_worker1_core = UINT32_MAX;
  status->abi_version = SAKAMOTO_PRODUCT_ABI_VERSION;
  status->api_version = SAKAMOTO_PRODUCT_API_VERSION;
  status->generation = generation;
  status->status_code = SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  strncpy (status->error_detail, "invalid Product Core JNI arguments",
           sizeof (status->error_detail) - 1U);
}

static jstring
bounded_jni_string (JNIEnv *env, const char *raw, size_t capacity)
{
  char copy[256];
  size_t limit = capacity < sizeof (copy) - 1U ? capacity : sizeof (copy) - 1U;
  size_t len = 0;
  if (raw != NULL)
    {
      while (len < limit && raw[len] != '\0')
        ++len;
      memcpy (copy, raw, len);
    }
  copy[len] = '\0';
  jstring out = (*env)->NewStringUTF (env, copy);
  if ((*env)->ExceptionCheck (env))
    return NULL;
  return out;
}

static jintArray
owner_id_array (JNIEnv *env, const uint32_t *values, uint32_t count)
{
  if (count > SAKAMOTO_PRODUCT_MAX_FLOW_OWNERS)
    return NULL;
  jintArray out = (*env)->NewIntArray (env, (jsize) count);
  if (out == NULL || (*env)->ExceptionCheck (env))
    return NULL;
  if (count > 0)
    {
      jint items[SAKAMOTO_PRODUCT_MAX_FLOW_OWNERS];
      for (uint32_t i = 0; i < count; ++i)
        items[i] = (jint) values[i];
      (*env)->SetIntArrayRegion (env, out, 0, (jsize) count, items);
      if ((*env)->ExceptionCheck (env))
        {
          (*env)->DeleteLocalRef (env, out);
          return NULL;
        }
    }
  return out;
}

static const char STATUS_FACTORY_SIG[] =
    "(IIIJZZZZZZ"
    "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
    "JIIIIIII[I[IIII"
    "JJJJJJZZIIIZZZ"
    "Ljava/lang/String;JJ)"
    "Lcom/sakamoto/snort/androidruntime/RuntimeControlNative$Status;";

static jobject
status_object (JNIEnv *env, jclass native_class,
               const sakamoto_product_status_t *status)
{
  if (native_class == NULL || status == NULL)
    return NULL;
  if (status->product_graph_worker_count > SAKAMOTO_PRODUCT_MAX_FLOW_OWNERS)
    return NULL;

  jmethodID factory = (*env)->GetStaticMethodID (
      env, native_class, "fromNative", STATUS_FACTORY_SIG);
  if (factory == NULL || (*env)->ExceptionCheck (env))
    return NULL;

  jobject result = NULL;
  jstring artifact_id = NULL;
  jstring api_identity = NULL;
  jstring vpp_revision = NULL;
  jstring error_detail = NULL;
  jstring policy_snapshot_identity = NULL;
  jintArray owner_cores = NULL;
  jintArray owner_threads = NULL;

  artifact_id = bounded_jni_string (env, status->artifact_id,
                                    sizeof (status->artifact_id));
  if (artifact_id == NULL)
    goto cleanup;
  api_identity = bounded_jni_string (env, status->api_identity,
                                     sizeof (status->api_identity));
  if (api_identity == NULL)
    goto cleanup;
  vpp_revision = bounded_jni_string (env, status->vpp_revision,
                                     sizeof (status->vpp_revision));
  if (vpp_revision == NULL)
    goto cleanup;
  error_detail = bounded_jni_string (env, status->error_detail,
                                     sizeof (status->error_detail));
  if (error_detail == NULL)
    goto cleanup;
  policy_snapshot_identity = bounded_jni_string (
      env, status->policy_snapshot_identity,
      sizeof (status->policy_snapshot_identity));
  if (policy_snapshot_identity == NULL)
    goto cleanup;

  owner_cores = owner_id_array (env, status->product_graph_vpp_owner_core,
                                status->product_graph_worker_count);
  if (owner_cores == NULL)
    goto cleanup;
  owner_threads = owner_id_array (
      env, status->product_graph_vpp_owner_thread_index,
      status->product_graph_worker_count);
  if (owner_threads == NULL)
    goto cleanup;

  result = (*env)->CallStaticObjectMethod (
      env, native_class, factory,
      (jint) status->abi_version,
      (jint) status->api_version,
      (jint) status->status_code,
      (jlong) status->generation,
      status->core_ready ? JNI_TRUE : JNI_FALSE,
      status->adapter_available ? JNI_TRUE : JNI_FALSE,
      status->protection_running ? JNI_TRUE : JNI_FALSE,
      status->plugin_loaded ? JNI_TRUE : JNI_FALSE,
      status->vapi_handle_live ? JNI_TRUE : JNI_FALSE,
      status->generation_live ? JNI_TRUE : JNI_FALSE,
      artifact_id,
      api_identity,
      vpp_revision,
      error_detail,
      (jlong) status->vpn_tun_fd_attached,
      (jint) status->product_graph_worker_count,
      (jint) status->product_graph_vpp_worker_count,
      (jint) status->product_graph_tun_io_worker_index,
      (jint) status->product_graph_vpp_main_core,
      (jint) status->product_graph_vpp_worker0_core,
      (jint) status->product_graph_vpp_worker1_thread_index,
      (jint) status->product_graph_vpp_worker1_core,
      owner_cores,
      owner_threads,
      (jint) status->product_graph_enabled,
      (jint) status->product_graph_accepting,
      (jint) status->product_graph_worker_layout_ready,
      (jlong) status->policy_requested_revision,
      (jlong) status->policy_active_revision,
      (jlong) status->policy_generation,
      (jlong) status->policy_snapshot_hash,
      (jlong) status->policy_worker0_revision,
      (jlong) status->policy_worker1_revision,
      status->policy_snapshot_empty ? JNI_TRUE : JNI_FALSE,
      status->policy_default_pass ? JNI_TRUE : JNI_FALSE,
      (jint) status->policy_gate_claim_count,
      (jint) status->policy_l4_rule_count,
      (jint) status->policy_last_apply_status_code,
      status->policy_mixed_revision ? JNI_TRUE : JNI_FALSE,
      status->policy_artifact_match ? JNI_TRUE : JNI_FALSE,
      status->policy_generation_match ? JNI_TRUE : JNI_FALSE,
      policy_snapshot_identity,
      (jlong) status->policy_drop_records,
      (jlong) status->policy_l4_match_records);
  if ((*env)->ExceptionCheck (env))
    {
      if (result != NULL)
        (*env)->DeleteLocalRef (env, result);
      result = NULL;
    }

cleanup:
  if (owner_threads != NULL)
    (*env)->DeleteLocalRef (env, owner_threads);
  if (owner_cores != NULL)
    (*env)->DeleteLocalRef (env, owner_cores);
  if (policy_snapshot_identity != NULL)
    (*env)->DeleteLocalRef (env, policy_snapshot_identity);
  if (error_detail != NULL)
    (*env)->DeleteLocalRef (env, error_detail);
  if (vpp_revision != NULL)
    (*env)->DeleteLocalRef (env, vpp_revision);
  if (api_identity != NULL)
    (*env)->DeleteLocalRef (env, api_identity);
  if (artifact_id != NULL)
    (*env)->DeleteLocalRef (env, artifact_id);
  return result;
}

JNIEXPORT jobject JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeConnect (
    JNIEnv *env, jclass clazz, jstring api_socket, jlong generation,
    jlongArray handle_out)
{
  sakamoto_product_status_t status;
  status_reset (&status, generation > 0 ? (uint64_t) generation : 0U);
  sakamoto_product_core_handle_t *handle = NULL;
  const char *socket = NULL;
  uint32_t code = SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  if (handle_out == NULL || (*env)->GetArrayLength (env, handle_out) < 1)
    return NULL;
  if (api_socket != NULL && generation > 0)
    {
      socket = (*env)->GetStringUTFChars (env, api_socket, NULL);
      if (socket == NULL)
        return NULL;
      jsize socket_length = (*env)->GetStringUTFLength (env, api_socket);
      sakamoto_product_bytes_t bytes = {
        .data = (const uint8_t *) socket,
        .length = (uint32_t) socket_length,
      };
      code = sakamoto_product_core_connect (bytes, (uint64_t) generation,
                                            &handle, &status);
      (*env)->ReleaseStringUTFChars (env, api_socket, socket);
    }
  /* Keep the function return and status tag consistent at the JNI seam. */
  if (status.status_code != code)
    status.status_code = code;
  jobject result = status_object (env, clazz, &status);
  if (result == NULL)
    {
      if (handle != NULL)
        (void) sakamoto_product_core_destroy (handle);
      return NULL;
    }
  jlong raw_handle = (jlong) (intptr_t) handle;
  (*env)->SetLongArrayRegion (env, handle_out, 0, 1, &raw_handle);
  if ((*env)->ExceptionCheck (env))
    {
      if (handle != NULL)
        (void) sakamoto_product_core_destroy (handle);
      (*env)->DeleteLocalRef (env, result);
      return NULL;
    }
  return result;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeObservationStart (
    JNIEnv *env, jclass clazz, jlong handle, jlong generation, jstring path,
    jlong boot_count)
{
  (void) clazz;
  if (!path) return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  const char *text = (*env)->GetStringUTFChars (env, path, NULL);
  if (!text) return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  sakamoto_product_bytes_t bytes = { (const uint8_t *) text, (uint32_t) strlen (text) };
  jint result = (jint) sakamoto_product_core_observation_start_at_boot (
      (sakamoto_product_core_handle_t *) (intptr_t) handle,
      generation > 0 ? (uint64_t) generation : 0U, bytes, (int64_t) boot_count);
  (*env)->ReleaseStringUTFChars (env, path, text);
  return result;
}

JNIEXPORT jobject JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeQuery (
    JNIEnv *env, jclass clazz, jlong handle, jlong generation)
{
  sakamoto_product_status_t status;
  status_reset (&status, generation > 0 ? (uint64_t) generation : 0U);
  sakamoto_product_core_handle_t *native_handle =
      (sakamoto_product_core_handle_t *) (intptr_t) handle;
  uint32_t code = sakamoto_product_core_query (
      native_handle, generation > 0 ? (uint64_t) generation : 0U, &status);
  if (status.status_code != code)
    status.status_code = code;
  return status_object (env, clazz, &status);
}

JNIEXPORT jlongArray JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativePolicyStartupState (
    JNIEnv *env, jclass clazz, jlong handle, jlong generation)
{
  (void) clazz;
  sakamoto_product_policy_startup_t state = {0};
  uint32_t code = SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  if (handle && generation > 0)
    {
      code = sakamoto_product_core_policy_startup_state (
          (sakamoto_product_core_handle_t *) (intptr_t) handle,
          (uint64_t) generation, &state);
    }
  jlong values[5] = {
    (jlong) code,
    (jlong) state.generation,
    (jlong) state.active_revision,
    (jlong) state.save_error,
    (jlong) state.compile_error,
  };
  jlongArray result = (*env)->NewLongArray (env, 5);
  if (result != NULL)
    (*env)->SetLongArrayRegion (env, result, 0, 5, values);
  return result;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeStopRoot (
    JNIEnv *env, jclass clazz, jlong handle, jlong generation)
{
  (void) env;
  (void) clazz;
  if (!handle || generation <= 0) return -(jint) SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  uint32_t stopped = 0;
  uint32_t code = sakamoto_product_core_stop_root (
    (sakamoto_product_core_handle_t *) (intptr_t) handle,
    (uint64_t) generation, &stopped);
  return code == SAKAMOTO_PRODUCT_OK ? (jint) stopped : -(jint) code;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativePublishNetwork (
    JNIEnv *env, jclass clazz, jlong handle, jlong generation,
    jlong revision, jlong event_elapsed_ns, jintArray pairs, jint dns_ifindex, jbyteArray dns)
{
  (void) clazz;
  if (!handle || generation <= 0 || revision <= 0 || event_elapsed_ns < 0 || !pairs)
    return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  jsize size = (*env)->GetArrayLength (env, pairs);
  if (size < 0 || size > 64 || size % 2)
    return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  jint values[64] = {0};
  (*env)->GetIntArrayRegion (env, pairs, 0, size, values);
  if ((*env)->ExceptionCheck (env)) return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  sakamoto_product_network_snapshot_t snapshot = {0};
  snapshot.revision = (uint64_t) revision;
  snapshot.event_elapsed_ns = (uint64_t) event_elapsed_ns;
  snapshot.count = (uint32_t) size / 2;
  for (uint32_t i = 0; i < snapshot.count; ++i)
    {
      snapshot.entries[i].linux_ifindex = (uint32_t) values[i * 2];
      snapshot.entries[i].context = (uint32_t) values[i * 2 + 1];
    }
  if (!dns || dns_ifindex < 0) return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  jsize dns_size = (*env)->GetArrayLength (env, dns);
  if (dns_size < 0 || dns_size > 4 * 17 || dns_size % 17)
    return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  jbyte dns_values[4 * 17] = {0};
  (*env)->GetByteArrayRegion (env, dns, 0, dns_size, dns_values);
  if ((*env)->ExceptionCheck (env)) return SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
  snapshot.dns_count = (uint32_t) dns_size / 17;
  snapshot.dns_ifindex = (uint32_t) dns_ifindex;
  for (uint32_t i = 0; i < snapshot.dns_count; ++i) {
    snapshot.dns[i].family = (uint8_t) dns_values[i * 17];
    memcpy (snapshot.dns[i].address, dns_values + i * 17 + 1, 16);
  }
  return (jint) sakamoto_product_core_publish_network (
    (sakamoto_product_core_handle_t *) (intptr_t) handle,
    (uint64_t) generation, &snapshot);
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeDisconnect (
    JNIEnv *env, jclass clazz, jlong handle)
{
  (void) env;
  (void) clazz;
  return (jint) sakamoto_product_core_disconnect (
      (sakamoto_product_core_handle_t *) (intptr_t) handle);
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeDestroy (
    JNIEnv *env, jclass clazz, jlong handle)
{
  (void) env;
  (void) clazz;
  return (jint) sakamoto_product_core_destroy (
      (sakamoto_product_core_handle_t *) (intptr_t) handle);
}

typedef struct {
    JavaVM *vm;
    jobject service;
    jmethodID dispatch;
    sakamoto_product_control_server_t *server;
} product_control_owner_t;

static JNIEnv *product_control_env(JavaVM *vm, int *attached) {
    JNIEnv *env = NULL;
    *attached = 0;
    jint result = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    if (result == JNI_EDETACHED) {
        if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return NULL;
        *attached = 1;
    } else if (result != JNI_OK) {
        return NULL;
    }
    return env;
}

static void product_control_release(JNIEnv *env, product_control_owner_t *owner) {
    (*env)->DeleteGlobalRef(env, owner->service);
    free(owner);
}

static jbyteArray product_control_array(JNIEnv *env, sakamoto_product_bytes_t bytes) {
    jbyteArray array = (*env)->NewByteArray(env, (jsize)bytes.length);
    if (array && bytes.length)
        (*env)->SetByteArrayRegion(env, array, 0, (jsize)bytes.length, (const jbyte *)bytes.data);
    return array;
}

static void product_control_call(void *context, uint32_t action, uint32_t profile,
    sakamoto_product_bytes_t request, sakamoto_control_reply_fn reply, void *sink) {
    (void)request;
    product_control_owner_t *owner = context;
    int attached;
    JNIEnv *env = product_control_env(owner->vm, &attached);
    if (!env) return;
    if ((*env)->PushLocalFrame(env, 4) == JNI_OK) {
        jbyteArray output = (*env)->CallObjectMethod(
            env, owner->service, owner->dispatch, (jint)action, (jint)profile);
        if (output && !(*env)->ExceptionCheck(env)) {
            jsize length = (*env)->GetArrayLength(env, output);
            if (length > 0 && (uint32_t)length <= SAKAMOTO_CONTROL_MAX_BYTES) {
                jbyte *data = (*env)->GetByteArrayElements(env, output, NULL);
                if (data) {
                    reply(sink, (sakamoto_product_bytes_t){(const uint8_t *)data, (uint32_t)length});
                    (*env)->ReleaseByteArrayElements(env, output, data, JNI_ABORT);
                }
            }
        }
        (*env)->PopLocalFrame(env, NULL);
    }
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (attached) (*owner->vm)->DetachCurrentThread(owner->vm);
}

JNIEXPORT jlong JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlStart(
    JNIEnv *env, jclass type, jstring path, jstring observation_store, jobject service) {
    (void)type;
    if (!path || !observation_store || !service) return 0;
    jclass service_type = (*env)->GetObjectClass(env, service);
    if (!service_type) return 0;
    jmethodID dispatch = (*env)->GetMethodID(env, service_type, "dispatchControl", "(II)[B");
    (*env)->DeleteLocalRef(env, service_type);
    if (!dispatch) return 0;
    product_control_owner_t *owner = calloc(1, sizeof(*owner));
    if (!owner) return 0;
    owner->dispatch = dispatch;
    if ((*env)->GetJavaVM(env, &owner->vm) != JNI_OK) { free(owner); return 0; }
    owner->service = (*env)->NewGlobalRef(env, service);
    if (!owner->service) { free(owner); return 0; }
    const char *path_chars = (*env)->GetStringUTFChars(env, path, NULL);
    if (!path_chars) { product_control_release(env, owner); return 0; }
    const char *store_chars = (*env)->GetStringUTFChars(env, observation_store, NULL);
    if (!store_chars) {
        (*env)->ReleaseStringUTFChars(env, path, path_chars);
        product_control_release(env, owner);
        return 0;
    }
    owner->server = sakamoto_product_control_start(
        (sakamoto_product_bytes_t){(const uint8_t *)path_chars, (uint32_t)strlen(path_chars)},
        (sakamoto_product_bytes_t){(const uint8_t *)store_chars, (uint32_t)strlen(store_chars)},
        owner, product_control_call);
    (*env)->ReleaseStringUTFChars(env, observation_store, store_chars);
    (*env)->ReleaseStringUTFChars(env, path, path_chars);
    if (!owner->server) { product_control_release(env, owner); return 0; }
    return (jlong)(uintptr_t)owner;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlPrepareSession(
    JNIEnv *env, jclass type, jlong server, jlong handle, jlong generation) {
    (void)env;
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner || !owner->server || !handle || generation <= 0) {
        return (jint)SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
    }
    return (jint)sakamoto_product_control_server_prepare_session(
        owner->server,
        (sakamoto_product_core_handle_t *)(uintptr_t)handle,
        (uint64_t)generation);
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlAttachSession(
    JNIEnv *env, jclass type, jlong server, jlong handle, jlong generation,
    jstring observation_store) {
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner || !owner->server || !handle || generation <= 0) {
        return (jint)SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
    }
    const char *store_chars = NULL;
    sakamoto_product_bytes_t store = {NULL, 0U};
    if (observation_store) {
        store_chars = (*env)->GetStringUTFChars(env, observation_store, NULL);
        if (!store_chars) return (jint)SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
        store.data = (const uint8_t *)store_chars;
        store.length = (uint32_t)strlen(store_chars);
    }
    uint32_t code = sakamoto_product_control_server_attach_session(
        owner->server,
        (sakamoto_product_core_handle_t *)(uintptr_t)handle,
        (uint64_t)generation,
        store);
    if (store_chars) (*env)->ReleaseStringUTFChars(env, observation_store, store_chars);
    return (jint)code;
}

JNIEXPORT void JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlDetachSession(
    JNIEnv *env, jclass type, jlong server) {
    (void)env;
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner || !owner->server) return;
    sakamoto_product_control_server_detach_session(owner->server);
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlInvalidateAppCatalog(
    JNIEnv *env, jclass type, jlong server, jboolean refresh_now) {
    (void)env;
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner || !owner->server) return (jint)SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
    return (jint)sakamoto_product_control_server_invalidate_app_catalog(
        owner->server, refresh_now ? 1U : 0U);
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlSetCtFastpath(
    JNIEnv *env, jclass type, jlong server, jboolean configured, jboolean enabled,
    jint slot_mask, jint shift, jint width, jint epoch, jint max_epoch,
    jstring degraded_reason) {
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner || !owner->server) return (jint)SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
    const char *reason_chars = NULL;
    sakamoto_product_bytes_t reason = {NULL, 0U};
    if (degraded_reason) {
        reason_chars = (*env)->GetStringUTFChars(env, degraded_reason, NULL);
        if (!reason_chars) return (jint)SAKAMOTO_PRODUCT_INVALID_ARGUMENT;
        reason.data = (const uint8_t *)reason_chars;
        reason.length = (uint32_t)strlen(reason_chars);
    }
    uint32_t code = sakamoto_product_control_server_set_ct_fastpath(
        owner->server,
        configured ? 1U : 0U,
        enabled ? 1U : 0U,
        (uint32_t)slot_mask,
        (uint8_t)shift,
        (uint8_t)width,
        (uint32_t)epoch,
        (uint32_t)max_epoch,
        reason);
    if (reason_chars) (*env)->ReleaseStringUTFChars(env, degraded_reason, reason_chars);
    return (jint)code;
}

JNIEXPORT jobjectArray JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlPolicyBootPaths(
    JNIEnv *env, jclass type, jlong server) {
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner || !owner->server) return NULL;
    uint8_t dir_buf[1024];
    uint8_t boot_buf[512];
    uint32_t dir_len = 0;
    uint32_t boot_len = 0;
    uint32_t code = sakamoto_product_control_policy_boot_paths(
        owner->server,
        dir_buf, (uint32_t)(sizeof(dir_buf) - 1U), &dir_len,
        boot_buf, (uint32_t)(sizeof(boot_buf) - 1U), &boot_len);
    if (code != SAKAMOTO_PRODUCT_OK) return NULL;
    dir_buf[dir_len] = '\0';
    boot_buf[boot_len] = '\0';
    jclass string_class = (*env)->FindClass(env, "java/lang/String");
    if (!string_class) return NULL;
    jobjectArray result = (*env)->NewObjectArray(env, 2, string_class, NULL);
    (*env)->DeleteLocalRef(env, string_class);
    if (!result) return NULL;
    jstring dir_str = (*env)->NewStringUTF(env, (const char *)dir_buf);
    jstring boot_str = (*env)->NewStringUTF(env, (const char *)boot_buf);
    if (!dir_str || !boot_str) {
        if (dir_str) (*env)->DeleteLocalRef(env, dir_str);
        if (boot_str) (*env)->DeleteLocalRef(env, boot_str);
        (*env)->DeleteLocalRef(env, result);
        return NULL;
    }
    (*env)->SetObjectArrayElement(env, result, 0, dir_str);
    (*env)->SetObjectArrayElement(env, result, 1, boot_str);
    (*env)->DeleteLocalRef(env, dir_str);
    (*env)->DeleteLocalRef(env, boot_str);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->DeleteLocalRef(env, result);
        return NULL;
    }
    return result;
}

JNIEXPORT void JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlShutdown(
    JNIEnv *env, jclass type, jlong server) {
    (void)type;
    product_control_owner_t *owner = (product_control_owner_t *)(uintptr_t)server;
    if (!owner) return;
    // Shutdown detaches any active session and joins all callback workers.
    sakamoto_product_control_shutdown(owner->server);
    product_control_release(env, owner);
}

typedef struct {
    JNIEnv *env;
    jbyteArray output;
} product_control_java_reply_t;

static void product_control_java_reply(void *context, sakamoto_product_bytes_t response) {
    product_control_java_reply_t *sink = context;
    sink->output = product_control_array(sink->env, response);
}

JNIEXPORT jbyteArray JNICALL
Java_com_sakamoto_snort_androidruntime_RuntimeControlNative_nativeControlStatus(
    JNIEnv *env, jclass type, jlong handle, jlong generation,
    jstring profile, jstring state, jlong status_generation,
    jstring health, jboolean protection_running,
    jstring error_code, jstring error_message) {
    (void)type;
    if (!profile || !state || !health) return NULL;

    const char *profile_chars = NULL;
    const char *state_chars = NULL;
    const char *health_chars = NULL;
    const char *error_code_chars = NULL;
    const char *error_message_chars = NULL;
    product_control_java_reply_t reply = {.env = env, .output = NULL};

    profile_chars = (*env)->GetStringUTFChars(env, profile, NULL);
    if (!profile_chars) goto cleanup;
    state_chars = (*env)->GetStringUTFChars(env, state, NULL);
    if (!state_chars) goto cleanup;
    health_chars = (*env)->GetStringUTFChars(env, health, NULL);
    if (!health_chars) goto cleanup;
    if (error_code) {
        error_code_chars = (*env)->GetStringUTFChars(env, error_code, NULL);
        if (!error_code_chars) goto cleanup;
    }
    if (error_message) {
        error_message_chars = (*env)->GetStringUTFChars(env, error_message, NULL);
        if (!error_message_chars) goto cleanup;
    }

    sakamoto_product_control_status_meta_t meta = {
        .profile = {
            (const uint8_t *)profile_chars,
            (uint32_t)(*env)->GetStringUTFLength(env, profile),
        },
        .state = {
            (const uint8_t *)state_chars,
            (uint32_t)(*env)->GetStringUTFLength(env, state),
        },
        .generation = status_generation > 0 ? (uint64_t)status_generation : 0U,
        .health = {
            (const uint8_t *)health_chars,
            (uint32_t)(*env)->GetStringUTFLength(env, health),
        },
        .protection_running = protection_running ? 1U : 0U,
        .error_code = error_code_chars
            ? (sakamoto_product_bytes_t){
                (const uint8_t *)error_code_chars,
                (uint32_t)(*env)->GetStringUTFLength(env, error_code),
            }
            : (sakamoto_product_bytes_t){NULL, 0U},
        .error_message = error_message_chars
            ? (sakamoto_product_bytes_t){
                (const uint8_t *)error_message_chars,
                (uint32_t)(*env)->GetStringUTFLength(env, error_message),
            }
            : (sakamoto_product_bytes_t){NULL, 0U},
    };

    sakamoto_product_control_status(
        (sakamoto_product_core_handle_t *)(uintptr_t)handle,
        generation > 0 ? (uint64_t)generation : 0U,
        &meta, product_control_java_reply, &reply);

cleanup:
    if (error_message_chars) (*env)->ReleaseStringUTFChars(env, error_message, error_message_chars);
    if (error_code_chars) (*env)->ReleaseStringUTFChars(env, error_code, error_code_chars);
    if (health_chars) (*env)->ReleaseStringUTFChars(env, health, health_chars);
    if (state_chars) (*env)->ReleaseStringUTFChars(env, state, state_chars);
    if (profile_chars) (*env)->ReleaseStringUTFChars(env, profile, profile_chars);
    if ((*env)->ExceptionCheck(env)) {
        if (reply.output) (*env)->DeleteLocalRef(env, reply.output);
        return NULL;
    }
    return reply.output;
}

typedef int (*sakamoto_android_setsocknetwork_fn)(uint64_t network, int fd);
static pthread_once_t sakamoto_multinet_once = PTHREAD_ONCE_INIT;
static sakamoto_android_setsocknetwork_fn sakamoto_setsocknetwork_sym;

static void sakamoto_init_multinet(void)
{
    void *lib = dlopen("libandroid.so", RTLD_LAZY | RTLD_LOCAL);
    if (lib) {
        void *sym = dlsym(lib, "android_setsocknetwork");
        memcpy(&sakamoto_setsocknetwork_sym, &sym, sizeof(sym));
    }
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_VpnSocketBroker_nativeRecvBatch(
    JNIEnv *env, jclass clazz, jint channel_fd, jbyteArray payload_buf,
    jintArray out_fds, jintArray out_counts)
{
    (void)clazz;
    if (channel_fd < 0 || !payload_buf || !out_fds || !out_counts) {
        return -1;
    }
    jsize payload_cap = (*env)->GetArrayLength(env, payload_buf);
    jsize fd_cap = (*env)->GetArrayLength(env, out_fds);
    jsize count_len = (*env)->GetArrayLength(env, out_counts);
    if (payload_cap <= 0 || payload_cap > 512 || fd_cap <= 0 || fd_cap > 16 || count_len < 2) {
        return -1;
    }

    unsigned char data[512];
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int) * 16)];
    } control;
    memset(&control, 0, sizeof(control));

    struct iovec span = {
        .iov_base = data,
        .iov_len = (size_t)payload_cap,
    };
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &span;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)fd_cap);

    ssize_t n;
    do {
        errno = 0;
        n = recvmsg((int)channel_fd, &message, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        int err = errno ? errno : EIO;
        jint meta[2] = { err, 0 };
        (*env)->SetIntArrayRegion(env, out_counts, 0, 2, meta);
        return -1;
    }

    int raw_fds[16];
    int fd_count = 0;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message); cmsg != NULL;
         cmsg = CMSG_NXTHDR(&message, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t payload_bytes = cmsg->cmsg_len >= CMSG_LEN(0)
                ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0)) : 0U;
            size_t num = payload_bytes / sizeof(int);
            for (size_t i = 0; i < num; ++i) {
                int fd = -1;
                memcpy(&fd, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
                if (fd_count < (int)fd_cap) {
                    raw_fds[fd_count++] = fd;
                } else if (fd >= 0) {
                    close(fd);
                    message.msg_flags |= MSG_CTRUNC;
                }
            }
        }
    }

    if (n == 0) {
        for (int i = 0; i < fd_count; ++i)
            if (raw_fds[i] >= 0) close(raw_fds[i]);
        jint meta[2] = { 0, 0 };
        (*env)->SetIntArrayRegion(env, out_counts, 0, 2, meta);
        return 0;
    }
    if (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
        for (int i = 0; i < fd_count; ++i)
            if (raw_fds[i] >= 0) close(raw_fds[i]);
        jint meta[2] = { (jint)n, fd_count };
        (*env)->SetIntArrayRegion(env, out_counts, 0, 2, meta);
        return -2;
    }

    (*env)->SetByteArrayRegion(env, payload_buf, 0, (jsize)n, (const jbyte *)data);
    if (fd_count > 0) {
        jint jf[16];
        for (int i = 0; i < fd_count; ++i) jf[i] = (jint)raw_fds[i];
        (*env)->SetIntArrayRegion(env, out_fds, 0, (jsize)fd_count, jf);
    }
    jint meta[2] = { (jint)n, (jint)fd_count };
    (*env)->SetIntArrayRegion(env, out_counts, 0, 2, meta);
    if ((*env)->ExceptionCheck(env)) {
        for (int i = 0; i < fd_count; ++i)
            if (raw_fds[i] >= 0) close(raw_fds[i]);
        return -1;
    }
    return 1;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_VpnSocketBroker_nativeBindSocket(
    JNIEnv *env, jclass clazz, jint fd, jlong net_handle)
{
    (void)env;
    (void)clazz;
    if (fd < 0 || net_handle == 0) return -EINVAL;
    pthread_once(&sakamoto_multinet_once, sakamoto_init_multinet);
    if (!sakamoto_setsocknetwork_sym) return -ENOSYS;
    errno = 0;
    if (sakamoto_setsocknetwork_sym((uint64_t)net_handle, (int)fd) != 0)
        return errno ? -errno : -EIO;
    return 0;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_VpnSocketBroker_nativeCloseFd(
    JNIEnv *env, jclass clazz, jint fd)
{
    (void)env;
    (void)clazz;
    if (fd < 0) return -EBADF;
    errno = 0;
    if (close((int)fd) != 0) return errno ? -errno : -EIO;
    return 0;
}

JNIEXPORT jint JNICALL
Java_com_sakamoto_snort_androidruntime_VpnSocketBroker_nativeSendControl(
    JNIEnv *env, jclass clazz, jint channel_fd, jbyteArray data, jint length)
{
    (void)clazz;
    if (channel_fd < 0 || !data || length <= 0 || length > 64) return -EINVAL;
    unsigned char buf[64];
    (*env)->GetByteArrayRegion(env, data, 0, length, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) return -EFAULT;
    errno = 0;
    ssize_t sent = sendto((int)channel_fd, buf, (size_t)length,
                          MSG_DONTWAIT | MSG_NOSIGNAL, NULL, 0);
    if (sent < 0) return errno ? -errno : -EIO;
    if (sent != (ssize_t)length) return -EIO;
    return 0;
}
