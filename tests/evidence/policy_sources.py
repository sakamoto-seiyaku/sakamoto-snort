"""Source snapshots for standalone policy, config and domain measurements."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY = (
    'src/product/core/policy/product_l4_policy.c',
    'src/product/core/policy/product_policy_cache.c',
)
DOMAIN = (
    'src/product/core/domain/product_domains.c',
    'src/product/core/domain/product_domains_rax.c',
    'src/product/adapters/memory/product_domains_memory.c',
    'src/product/adapters/memory/product_rax_backend.c',
)
STORAGE = (
    'src/product/runtime/config/product_rule_config.c',
    'src/product/adapters/storage/product_config_storage.c',
)
CONFIG = POLICY + DOMAIN + STORAGE
INCLUDE = ('src/product/include', 'src/product/core/domain',
           'src/product/core/policy', 'src/product/runtime/config')


def includes(root):
    return ['-I' + str(root / directory) for directory in INCLUDE]


def headers(directory):
    return tuple(str(p.relative_to(ROOT)) for p in sorted((ROOT / directory).glob('*.h')))


POLICY_INPUTS = POLICY + headers('src/product/core/policy') + (
    'src/product/core/recognition/product_sni.h',
    'src/product/core/recognition/product_protocol_catalog.h',
)
DOMAIN_INPUTS = DOMAIN + headers('src/product/core/domain') + (
    'src/product/include/sakamoto_product_domains.h',
    'src/product/include/sakamoto/product/sakamoto_product_domains.h',
    'third_party/rax/rax.c', 'third_party/rax/rax.h', 'third_party/rax/serverassert.h',
)
CONFIG_INPUTS = POLICY_INPUTS + DOMAIN_INPUTS + STORAGE + headers('src/product/runtime/config') + (
    'src/product/include/sakamoto_product_rule_config.h',
    'src/product/include/sakamoto/product/sakamoto_product_rule_config.h',
    'src/product/core/dns/product_dns_route.h',
    'src/product/core/recognition/product_text.h',
)
