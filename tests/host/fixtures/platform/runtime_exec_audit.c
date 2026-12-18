// SPDX-License-Identifier: AGPL-3.0-only
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Resolve before fork: the child may be running on the parent's vfork stack. */
#define HOOKS(X) X(execve) X(execv) X(execvp) X(execvpe) X(posix_spawn) X(posix_spawnp) X(dlopen)
#define DECLARE(fn) static __typeof__(&fn) next_##fn;
HOOKS(DECLARE)

static char audit_log[PATH_MAX];
static char fixtures_dir[PATH_MAX];
static size_t fixtures_dir_len;
static struct sockaddr_un audit_sock;
static socklen_t audit_sock_len;
static int allow_javac;

static void record_fixture(const char *tag, const char *path);

__attribute__((constructor)) static void init_hooks(void)
{
#define RESOLVE(fn) next_##fn = dlsym(RTLD_NEXT, #fn); if (!next_##fn) _exit(125);
    HOOKS(RESOLVE)
    const char *path = getenv("SAKAMOTO_EXEC_AUDIT_LOG");
    if (!path)
        path = getenv("SAKAMOTO_RUNTIME_AUDIT_LOG");
    if (path && strlen(path) < sizeof(audit_log))
        memcpy(audit_log, path, strlen(path) + 1);
    const char *fdir = getenv("SAKAMOTO_HOST_FIXTURES_DIR");
    if (fdir && *fdir) {
        if (!realpath(fdir, fixtures_dir) && strlen(fdir) < sizeof(fixtures_dir))
            memcpy(fixtures_dir, fdir, strlen(fdir) + 1);
        fixtures_dir_len = strlen(fixtures_dir);
        while (fixtures_dir_len > 1 && fixtures_dir[fixtures_dir_len - 1] == '/')
            fixtures_dir[--fixtures_dir_len] = '\0';
    }
    const char *sock = getenv("SAKAMOTO_EXEC_AUDIT_SOCK");
    if (sock && *sock) {
        size_t slen = strlen(sock);
        if (slen < sizeof(audit_sock.sun_path)) {
            memset(&audit_sock, 0, sizeof(audit_sock));
            audit_sock.sun_family = AF_UNIX;
            memcpy(audit_sock.sun_path, sock, slen + 1);
            audit_sock_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen + 1);
        }
    }
    allow_javac = getenv("SAKAMOTO_AUDIT_ALLOW_JAVAC") != NULL;
    char self_exe[PATH_MAX];
    ssize_t self_len = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (self_len > 0) {
        self_exe[self_len] = '\0';
        record_fixture("FIXTURE_EXEC\t", self_exe);
    }
}

/* The audit DSO precedes libasan but does not interpose allocation functions. */
const char *__asan_default_options(void)
{
    return "verify_asan_link_order=0";
}

static int forbidden(const char *path)
{
    static const char *const tools[] = {
        "cc", "c++", "gcc", "g++", "clang", "clang++", "ar", "llvm-ar", "gcc-ar",
        "ranlib", "gcc-ranlib", "llvm-ranlib", "cmake", "ninja", "cargo", "rustc",
        "javac", "d8", "aapt2", "ld", "lld", "ld.lld"
    };
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (!strcmp(base, "javac") && allow_javac)
        return 0;
    const char *end = base + strlen(base);
    const char *suffix = end;
    while (suffix > base && ((suffix[-1] >= '0' && suffix[-1] <= '9') || suffix[-1] == '.'))
        --suffix;
    if (suffix < end && suffix > base && suffix[-1] == '-')
        end = suffix - 1;
    for (size_t i = 0; i < sizeof(tools)/sizeof(*tools); ++i) {
        size_t n = strlen(tools[i]);
        if ((size_t)(end - base) >= n && (end - base == (ptrdiff_t)n || end[-(ptrdiff_t)n-1] == '-')
            && !memcmp(end - n, tools[i], n))
            return 1;
    }
    return 0;
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        buf += n;
        len -= n;
    }
    return 0;
}

static int send_dgram(const char *buf, size_t len)
{
    if (!audit_sock_len)
        return -1;
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (s < 0)
        return -1;
    ssize_t n;
    do {
        n = sendto(s, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT,
                   (const struct sockaddr *)&audit_sock, audit_sock_len);
    } while (n < 0 && errno == EINTR);
    close(s);
    return n == (ssize_t)len ? 0 : -1;
}

static int deny(const char *path)
{
    if (!forbidden(path))
        return 0;
    char line[PATH_MAX + 96] = "Forbidden runtime tool (exec): ";
    size_t len = strlen(line), n = strnlen(path, PATH_MAX);
    memcpy(line + len, path, n);
    len += n;
    memcpy(line + len, " [pid=", 6);
    len += 6;
    unsigned pid = getpid();
    char digits[16];
    size_t count = 0;
    do {
        digits[count++] = '0' + pid % 10;
        pid /= 10;
    } while (pid);
    while (count)
        line[len++] = digits[--count];
    line[len++] = ']';
    line[len++] = '\n';
    int recorded = 0;
    if (*audit_log) {
        int fd = open(audit_log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) {
            recorded = write_all(fd, line, len) == 0;
            close(fd);
        }
    }
    if (send_dgram(line, len) == 0)
        recorded = 1;
    if (!recorded) {
        write_all(STDERR_FILENO, line, len);
        _exit(125);
    }
    errno = EACCES;
    return 1;
}

/* Stack-only, vfork-safe fixture execution/dlopen recorder. */
static void record_fixture(const char *tag, const char *path)
{
    if (!audit_sock_len || !path || !*path)
        return;
    int match = (fixtures_dir_len
                 && strncmp(path, fixtures_dir, fixtures_dir_len) == 0
                 && path[fixtures_dir_len] == '/')
                || strstr(path, "/fixtures/") != NULL;
    if (!match)
        return;
    char line[PATH_MAX + 32];
    size_t tlen = strlen(tag);
    size_t plen = strnlen(path, PATH_MAX - 1);
    if (tlen + plen + 1 >= sizeof(line))
        return;
    memcpy(line, tag, tlen);
    memcpy(line + tlen, path, plen);
    line[tlen + plen] = '\n';
    send_dgram(line, tlen + plen + 1);
}

/* Fixture EXEC is recorded ONLY in init_hooks() via /proc/self/exe after the
 * new image has actually loaded; failed exec/spawn attempts never score. */
#define EXEC(fn) int fn(const char *path, char *const argv[]) { \
    return deny(path) ? -1 : next_##fn(path, argv); }
#define EXEC_ENV(fn) int fn(const char *path, char *const argv[], char *const envp[]) { \
    return deny(path) ? -1 : next_##fn(path, argv, envp); }
#define SPAWN(fn) int fn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions, \
                         const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) { \
    return deny(path) ? EACCES : next_##fn(pid, path, actions, attr, argv, envp); }
EXEC(execv)
EXEC(execvp)
EXEC_ENV(execve)
EXEC_ENV(execvpe)
SPAWN(posix_spawn)
SPAWN(posix_spawnp)

void *dlopen(const char *filename, int flags)
{
    if (!next_dlopen) {
        next_dlopen = dlsym(RTLD_NEXT, "dlopen");
        if (!next_dlopen)
            _exit(125);
    }
    void *handle = next_dlopen(filename, flags);
    if (handle && filename && *filename)
        record_fixture("FIXTURE_DLOPEN\t", filename);
    return handle;
}

/* The variadic interfaces forward to the equivalent vector forms without malloc. */
static int exec_list(const char *path, const char *arg, va_list args, int search, int env)
{
    if (deny(path))
        return -1;
    va_list copy;
    va_copy(copy, args);
    size_t count = 0;
    for (const char *p = arg; p; p = va_arg(copy, char *))
        ++count;
    va_end(copy);
    char *argv[count + 1];
    argv[0] = (char *)arg;
    for (size_t i = 1; i <= count; ++i)
        argv[i] = va_arg(args, char *);
    if (env)
        return next_execve(path, argv, va_arg(args, char **));
    return search ? next_execvp(path, argv) : next_execv(path, argv);
}

#define LIST(fn, search, env) int fn(const char *path, const char *arg, ...) { \
    va_list args; va_start(args, arg); \
    int rc = exec_list(path, arg, args, search, env); \
    va_end(args); return rc; }
LIST(execl, 0, 0)
LIST(execlp, 1, 0)
LIST(execle, 0, 1)
