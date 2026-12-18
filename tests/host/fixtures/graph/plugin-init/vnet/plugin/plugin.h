#ifndef SAKAMOTO_TEST_VNET_PLUGIN_H
#define SAKAMOTO_TEST_VNET_PLUGIN_H
typedef struct {
  const char *version;
  const char *description;
} vlib_plugin_registration_t;
#define VLIB_PLUGIN_REGISTER() vlib_plugin_registration_t vlib_plugin_registration
#endif
