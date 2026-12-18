/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_domains_internal.h"
#include <assert.h>
#include <string.h>

static int name_valid(const uint8_t *name, size_t length, int service_labels) {
    if (!length || length > 253) return 0;
    size_t label = 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned c = name[i];
        if (c == '.') {
            if (!label || name[i - 1] == '-') return 0;
            label = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || (service_labels && c == '_')) ||
                (!label && c == '-') || ++label > 63) return 0;
        }
    }
    return label && name[length - 1] != '-';
}

int product_domains_normalize(sakamoto_product_domains_t *source) {
    if (!source || source->list_count > SAKAMOTO_DOMAIN_MAX_LISTS ||
        source->entry_count > SAKAMOTO_DOMAIN_MAX_ENTRIES) return PRODUCT_DOMAINS_INVALID;
    for (uint32_t i = 0; i < source->entry_count; ++i) {
        sakamoto_product_domain_entry_t *entry = &source->entries[i];
        if (entry->list >= source->list_count || entry->mode > 1 ||
            !entry->length || entry->length > 254) return PRODUCT_DOMAINS_INVALID;
        for (size_t j = entry->length; j < sizeof entry->name; ++j)
            if (entry->name[j]) return PRODUCT_DOMAINS_INVALID;
        if (entry->name[entry->length - 1] == '.') entry->name[--entry->length] = 0;
        if (!name_valid(entry->name, entry->length, 0)) return PRODUCT_DOMAINS_INVALID;
        for (size_t j = 0; j < entry->length; ++j)
            if (entry->name[j] >= 'A' && entry->name[j] <= 'Z') entry->name[j] += 'a' - 'A';
    }
    memset(source->entries + source->entry_count, 0,
           (SAKAMOTO_DOMAIN_MAX_ENTRIES - source->entry_count) * sizeof source->entries[0]);
    return PRODUCT_DOMAINS_OK;
}

static void reverse_key(uint8_t *key, const uint8_t *name, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        uint8_t c = name[length - i - 1];
        key[i + 1] = c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
    }
}

int product_domains_build(const sakamoto_product_domains_t *source, product_domains_t **out) {
    if (!out) return PRODUCT_DOMAINS_INVALID;
    *out = NULL;
    if (!source || source->list_count > SAKAMOTO_DOMAIN_MAX_LISTS ||
        source->entry_count > SAKAMOTO_DOMAIN_MAX_ENTRIES) return PRODUCT_DOMAINS_INVALID;
    for (uint32_t i = 0; i < source->entry_count; ++i)
        if (source->entries[i].list >= source->list_count || source->entries[i].mode > 1 ||
            !name_valid(source->entries[i].name, source->entries[i].length, 0))
            return PRODUCT_DOMAINS_INVALID;
    if (!source->entry_count) return PRODUCT_DOMAINS_OK;
    void *heap = product_domains_memory_heap();
    product_domains_t *domains = product_domains_memory_alloc(heap, sizeof *domains);
    if (!domains) return PRODUCT_DOMAINS_MEMORY;
    memset(domains, 0, sizeof *domains);
    domains->heap = heap;
    domains->bytes = product_domains_memory_size(domains);
    product_domains_t *previous = product_domains_building;
    product_domains_building = domains;
    domains->tree = product_rax_create();
    int result = PRODUCT_DOMAINS_MEMORY;
    if (!domains->tree) goto done;
    for (uint32_t i = 0; i < source->entry_count; ++i) {
        const sakamoto_product_domain_entry_t *entry = &source->entries[i];
        uint8_t key[SAKAMOTO_DOMAIN_NAME_BYTES];
        key[0] = entry->mode;
        reverse_key(key, entry->name, entry->length);
        void *found = NULL;
        int exists = product_rax_find(domains->tree, key, entry->length + 1, &found);
        uint64_t membership = UINT64_C(1) << entry->list;
        if (exists) { *(uint64_t *)found |= membership; continue; }
        uint64_t *value = &domains->values[domains->values_used];
        *value = membership;
        if (!product_rax_insert(domains->tree, key, entry->length + 1, value)) goto done;
        ++domains->values_used;
    }
    result = PRODUCT_DOMAINS_OK;
done:
    product_domains_building = previous;
    if (result) product_domains_destroy(domains);
    else *out = domains;
    return result;
}

void product_domains_destroy(product_domains_t *domains) {
    if (!domains) return;
    product_domains_t *previous = product_domains_building;
    product_domains_building = domains;
    if (domains->tree) product_rax_destroy(domains->tree);
    assert(domains->bytes == product_domains_memory_size(domains));
    product_domains_building = previous;
    product_domains_memory_free(domains->heap, domains);
}

static uint64_t match_name(const product_domains_t *domains, const uint8_t *name, size_t length) {
    uint8_t key[SAKAMOTO_DOMAIN_NAME_BYTES];
    reverse_key(key, name, length);
    key[0] = SAKAMOTO_DOMAIN_EXACT;
    void *value = NULL;
    int exists = product_rax_find(domains->tree, key, length + 1, &value);
    uint64_t memberships = exists ? *(const uint64_t *)value : 0;
    key[0] = SAKAMOTO_DOMAIN_DESCENDANTS;
    for (size_t end = 1; end <= length; ++end) {
        if (end != length && key[end + 1] != '.') continue;
        exists = product_rax_find(domains->tree, key, end + 1, &value);
        if (exists) memberships |= *(const uint64_t *)value;
    }
    return memberships;
}
uint64_t product_domains_match(const product_domains_t *domains, const uint8_t *name, size_t length) {
    if (!domains || !name || !name_valid(name, length, 0)) return 0;
    return match_name(domains, name, length);
}
int product_domains_lookup_dns(const product_domains_t *domains, const uint8_t *name,
                                size_t length, uint64_t *memberships) {
    if (!memberships) return PRODUCT_DOMAINS_INVALID;
    *memberships = 0;
    /* Source entries cannot name the root. A valid DNS root QName therefore
     * has known zero membership without changing source or SNI grammar. */
    if (name && length == 1 && name[0] == '.') return PRODUCT_DOMAINS_OK;
    if (!name || !name_valid(name, length, 1)) return PRODUCT_DOMAINS_INVALID;
    if (domains) *memberships = match_name(domains, name, length);
    return PRODUCT_DOMAINS_OK;
}
size_t product_domains_bytes(const product_domains_t *domains) { return domains ? domains->bytes : 0; }
