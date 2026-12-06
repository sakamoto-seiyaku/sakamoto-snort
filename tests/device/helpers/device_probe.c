/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * Minimal arm64 Android device-side HTTP & DNS probe helper for Sakamoto acceptance tests.
 *
 * Designed to run under `su <app_uid> -g 3003` so outbound TCP/UDP traffic carries the
 * real installed application UID while exiting immediately on the first HTTP 200 OK
 * response or first matching UDP DNS reply, and enforcing exact millisecond timeouts.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int parse_int_range(const char *s, int min_v, int max_v, int *out) {
    if (s == NULL || s[0] == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < min_v || v > max_v) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int hex_decode(const char *hex, uint8_t *out, size_t cap) {
    if (hex == NULL) {
        return -1;
    }
    size_t n = strlen(hex);
    if (n == 0 || (n % 2) != 0 || (n / 2) > cap) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(int ms) {
    if (ms <= 0) {
        return;
    }
    struct timespec req;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

static int poll_with_deadline(int fd, short events, int64_t deadline_ms) {
    for (;;) {
        int64_t rem = deadline_ms - monotonic_ms();
        if (rem <= 0) {
            return 0;
        }
        int wait_ms = rem > INT_MAX ? INT_MAX : (int)rem;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        return pr;
    }
}

static void close_socket(int fd, int abort_linger) {
    if (abort_linger) {
        /* Force immediate TCP RST/TCB teardown on timeout or error in Root mode
         * so Android's kernel does not retain an orphaned FIN_WAIT_1 socket that
         * retransmits blocked payloads after the firewall stops. In VPN mode,
         * keep normal FIN close so lwIP/hev-socks5-tunnel propagates an immediate
         * session-close event (end_reason=3) to VPP instead of waiting 30s idle. */
        struct linger lg;
        lg.l_onoff = 1;
        lg.l_linger = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, (socklen_t)sizeof(lg));
    }
    close(fd);
}

static int run_http(int argc, char **argv) {
    if (argc < 8) {
        return 2;
    }
    const char *ip = argv[2];
    const char *host = argv[4];
    const char *path = argv[5];
    int port = 0;
    int connect_delay_ms = 0;
    int timeout_ms = 0;
    int abort_linger = 0;
    if (parse_int_range(argv[3], 1, 65535, &port) != 0 ||
        parse_int_range(argv[6], 0, 60000, &connect_delay_ms) != 0 ||
        parse_int_range(argv[7], 1, 120000, &timeout_ms) != 0) {
        return 2;
    }
    if (argc >= 9 && parse_int_range(argv[8], 0, 1, &abort_linger) != 0) {
        return 2;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 3;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close_socket(fd, abort_linger);
        return 3;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        close_socket(fd, abort_linger);
        return 4;
    }

    int64_t connect_deadline = monotonic_ms() + timeout_ms;
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0 && errno != EINPROGRESS) {
        close_socket(fd, abort_linger);
        return 5;
    }
    if (rc < 0) {
        int pr = poll_with_deadline(fd, POLLOUT, connect_deadline);
        if (pr == 0) {
            close_socket(fd, abort_linger);
            return 124;
        }
        if (pr < 0) {
            close_socket(fd, abort_linger);
            return 5;
        }
        int err = 0;
        socklen_t len = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
            close_socket(fd, abort_linger);
            return 6;
        }
    }

    sleep_ms(connect_delay_ms);

    char req[1024];
    int req_len = snprintf(
        req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
        path, host);
    if (req_len <= 0 || (size_t)req_len >= sizeof(req)) {
        close_socket(fd, abort_linger);
        return 2;
    }

    int64_t io_deadline = monotonic_ms() + timeout_ms;
    int sent = 0;
    while (sent < req_len) {
        int pr = poll_with_deadline(fd, POLLOUT, io_deadline);
        if (pr == 0) {
            close_socket(fd, abort_linger);
            return 124;
        }
        if (pr < 0) {
            close_socket(fd, abort_linger);
            return 7;
        }
        ssize_t w = send(fd, req + sent, (size_t)(req_len - sent), MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            close_socket(fd, abort_linger);
            return 7;
        }
        if (w == 0) {
            close_socket(fd, abort_linger);
            return 7;
        }
        sent += (int)w;
    }

    char buf[4096];
    int total = 0;
    while (total < (int)sizeof(buf) - 1) {
        int pr = poll_with_deadline(fd, POLLIN, io_deadline);
        if (pr == 0) {
            if (total > 0) {
                (void)fwrite(buf, 1, (size_t)total, stdout);
                (void)fflush(stdout);
                close(fd);
                return 0;
            }
            close_socket(fd, abort_linger);
            return 124;
        }
        if (pr < 0) {
            close_socket(fd, abort_linger);
            return total > 0 ? 0 : 8;
        }
        ssize_t r = recv(fd, buf + total, sizeof(buf) - 1 - (size_t)total, 0);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (total > 0) {
                (void)fwrite(buf, 1, (size_t)total, stdout);
                (void)fflush(stdout);
                close(fd);
                return 0;
            }
            close_socket(fd, abort_linger);
            return 8;
        }
        if (r == 0) {
            break;
        }
        total += (int)r;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL && strstr(buf, "200 OK") != NULL) {
            break;
        }
    }

    if (total > 0) {
        (void)fwrite(buf, 1, (size_t)total, stdout);
        (void)fflush(stdout);
    }
    close(fd);
    return 0;
}

static int run_dns(int argc, char **argv) {
    if (argc < 8) {
        return 2;
    }
    const char *ip = argv[2];
    const char *qhex = argv[4];
    const char *whex = argv[5];
    int port = 0;
    int warm_delay_ms = 0;
    int timeout_ms = 0;
    if (parse_int_range(argv[3], 1, 65535, &port) != 0 ||
        parse_int_range(argv[6], 0, 60000, &warm_delay_ms) != 0 ||
        parse_int_range(argv[7], 1, 120000, &timeout_ms) != 0) {
        return 2;
    }

    uint8_t qbuf[512];
    uint8_t wbuf[512];
    uint8_t rbuf[2048];
    int qlen = hex_decode(qhex, qbuf, sizeof(qbuf));
    if (qlen < 12) {
        return 3;
    }

    int wlen = 0;
    if (whex[0] != '\0' && strcmp(whex, "-") != 0) {
        wlen = hex_decode(whex, wbuf, sizeof(wbuf));
        if (wlen < 12) {
            return 3;
        }
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 4;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        close(fd);
        return 5;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return 6;
    }

    if (wlen >= 12) {
        (void)send(fd, wbuf, (size_t)wlen, 0);
        sleep_ms(warm_delay_ms);
        /* Drain any warm-up reply without blocking. */
        struct pollfd dp;
        dp.fd = fd;
        dp.events = POLLIN;
        dp.revents = 0;
        while (poll(&dp, 1, 0) > 0) {
            if (recv(fd, rbuf, sizeof(rbuf), MSG_DONTWAIT) <= 0) {
                break;
            }
        }
    }

    if (send(fd, qbuf, (size_t)qlen, 0) != qlen) {
        close(fd);
        return 7;
    }

    int64_t deadline = monotonic_ms() + timeout_ms;
    for (;;) {
        int pr = poll_with_deadline(fd, POLLIN, deadline);
        if (pr == 0) {
            close(fd);
            return 124;
        }
        if (pr < 0) {
            close(fd);
            return 8;
        }
        ssize_t r = recv(fd, rbuf, sizeof(rbuf), 0);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            close(fd);
            return 8;
        }
        if (r >= 12 && rbuf[0] == qbuf[0] && rbuf[1] == qbuf[1]) {
            for (ssize_t i = 0; i < r; i++) {
                printf("%02x", rbuf[i]);
            }
            putchar('\n');
            (void)fflush(stdout);
            close(fd);
            return 0;
        }
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    if (strcmp(argv[1], "http") == 0) {
        return run_http(argc, argv);
    }
    if (strcmp(argv[1], "dns") == 0) {
        return run_dns(argc, argv);
    }
    return 2;
}
