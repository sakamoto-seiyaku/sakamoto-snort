#include <stdlib.h>

void product_vpn_tun_mode_init(void);
int product_vpn_tun_product_mode(void);
int product_vpn_tun_enabled(void);

static int getenv_calls;
char *__real_getenv(const char *name);
char *__wrap_getenv(const char *name) {
  ++getenv_calls;
  return __real_getenv(name);
}

int main(int argc, char **argv) {
  if (argc != 3) return 10;
  product_vpn_tun_mode_init();
  const int calls_after_init = getenv_calls;
  if (calls_after_init < 1 || calls_after_init > 3) return 11;
  if (setenv("SAKAMOTO_RUNTIME_PROFILE", "root", 1) ||
      unsetenv("SAKAMOTO_PRODUCT_VPN_PRODUCT") ||
      unsetenv("SAKAMOTO_PRODUCT_VPN_GRAPH_VALIDATION")) return 12;
  product_vpn_tun_mode_init(); /* An accidental second init cannot change this process. */
  if (getenv_calls != calls_after_init) return 15;
  for (int i = 0; i < 100000; ++i) {
    if (product_vpn_tun_product_mode() != atoi(argv[1]) ||
        product_vpn_tun_enabled() != atoi(argv[2])) return 13;
  }
  return getenv_calls == calls_after_init ? 0 : 14;
}
