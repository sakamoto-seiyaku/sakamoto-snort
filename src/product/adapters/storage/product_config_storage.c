/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "../../runtime/config/product_config_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <unistd.h>

static uint32_t load_source(product_rule_config_t *c) {
    int fd = open(c->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return SAKAMOTO_RULE_CONFIG_IO;
    struct stat st;
    uint8_t *bytes = malloc(SOURCE_BYTES);
    size_t length = 0;
    int valid = bytes && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
                (uint64_t)st.st_size <= SOURCE_BYTES;
    while (valid && length < (size_t)st.st_size) {
        ssize_t n = read(fd, bytes + length, (size_t)st.st_size - length);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            valid = 0;
            break;
        }
        length += (size_t)n;
    }
    close(fd);
    uint32_t result = valid ? product_config_decode(c, bytes, length) : SAKAMOTO_RULE_CONFIG_IO;
    free(bytes);
    if (result) {
        memset(&c->state, 0, sizeof(c->state));
        c->retained_count = 0;
    }
    return result;
}
uint32_t product_config_save_source(product_rule_config_t *config, const product_rule_config_t *candidate) {
    uint8_t *bytes = malloc(SOURCE_BYTES);
    size_t path_size = strlen(config->path) + 16;
    char *temporary = malloc(path_size), *parent = strdup(config->path);
    if (!bytes || !temporary || !parent) {
        free(bytes);
        free(temporary);
        free(parent);
        return SAKAMOTO_RULE_CONFIG_IO;
    }
    size_t length = product_config_encode(candidate, bytes);
    snprintf(temporary, path_size, "%s.tmp.XXXXXX", config->path);
    char *slash = strrchr(parent, '/');
    if (slash == parent)
        slash[1] = 0;
    else
        *slash = 0;
    int directory = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(parent);
    int fd = -1;
    uint32_t result = SAKAMOTO_RULE_CONFIG_IO;
    struct stat owner;
    if (directory < 0 || fstat(directory, &owner))
        goto done;
    fd = mkstemp(temporary);
    if (fd < 0)
        goto done;
    if (geteuid() == 0 && fchown(fd, owner.st_uid, owner.st_gid))
        goto done;
    if (fchmod(fd, 0600))
        goto done;
    for (size_t written = 0; written < length;) {
        ssize_t n = write(fd, bytes + written, length - written);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            goto done;
        written += (size_t)n;
    }
    if (fsync(fd))
        goto done;
    if (close(fd)) {
        fd = -1;
        goto done;
    }
    fd = -1;
    if (rename(temporary, config->path))
        goto done;
    /* The rename has saved complete bytes even if directory durability fails. */
    config->state = candidate->state;
    config->retained_count = candidate->retained_count;
    memcpy(config->retained, candidate->retained, sizeof(config->retained));
    if (fsync(directory)) {
        result = SAKAMOTO_RULE_CONFIG_DURABILITY_UNCERTAIN;
        goto done;
    }
    result = 0;
done:
    if (fd >= 0)
        close(fd);
    if (directory >= 0)
        close(directory);
    unlink(temporary);
    free(temporary);
    free(bytes);
    return result;
}
product_rule_config_t *product_rule_config_open(const char *path) {
    if (!path || path[0] != '/' || !path[1])
        return NULL;
    product_rule_config_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->path = strdup(path);
    if (!c->path) {
        free(c);
        return NULL;
    }
    struct stat st;
    if (lstat(path, &st) && errno == ENOENT) {
        product_rule_config_t *empty = calloc(1, sizeof(*empty));
        if (!empty)
            c->state.save_error = SAKAMOTO_RULE_CONFIG_IO;
        else {
            empty->state.saved_revision = 1;
            c->state.save_error = product_config_save_source(c, empty);
            free(empty);
        }
    } else
        c->state.save_error = load_source(c);
    c->state.error_index = UINT32_MAX;
    return c;
}

int product_config_random(uint64_t *value) {
    ssize_t count;
    do {
        count = getrandom(value, sizeof(*value), 0);
    } while (count < 0 && errno == EINTR);
    return count == sizeof(*value);
}
