/* SPDX-License-Identifier: AGPL-3.0-only */
/* Matrix traffic only. The parent owns both namespaces and keeps the open
 * TCP streams after drain so it can publish DROP on those very sockets. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { FLOWS = 16, TCP_TRIALS = 48, UDP_TRIALS = 512, MESSAGE = 128 };

static void
check(int ok, const char *what)
{
    if (!ok) {
        perror(what);
        exit(1);
    }
}

static double
now(void)
{
    struct timespec ts;
    check(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock");
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

struct stream {
    int tx, rx;
    uint64_t sent, received;
};

static pthread_barrier_t ready;
#ifdef VERIFY_STREAM_BYTES
/* Two adjacent copies let partial writes and verification span a wrap. */
enum { PERIOD = 65536 };
static char pattern[2 * FLOWS][2 * PERIOD];
#else
static const char block[65536];
#endif

struct bulk_worker {
    struct stream *streams;
    int begin, end;
    double cutoff, finish;
};

static void *
pump(void *arg)
{
    struct bulk_worker *worker = arg;
    char sink[262144];
    struct pollfd fds[4 * FLOWS];
    pthread_barrier_wait(&ready);
    double cutoff = worker->cutoff;
    for (;;) {
        double t = now();
        int sending = t < cutoff, active = 0;
        for (int i = worker->begin; i < worker->end; ++i) {
            struct stream *s = &worker->streams[i];
            if (sending)
                fds[active++] = (struct pollfd){.fd=s->tx, .events=POLLOUT};
            if (s->sent > s->received)
                fds[active++] = (struct pollfd){.fd=s->rx, .events=POLLIN};
        }
        if (!active) break;
        check(t < cutoff + 8, "bulk drain timeout");
        check(poll(fds, active, 1000) >= 0, "poll");
        int at = 0;
        for (int i = worker->begin; i < worker->end; ++i) {
            struct stream *s = &worker->streams[i];
            int outstanding = s->sent > s->received;
            if (sending && fds[at++].revents) {
#ifdef VERIFY_STREAM_BYTES
                ssize_t n = send(s->tx, pattern[i] + s->sent % PERIOD, PERIOD, MSG_DONTWAIT | MSG_NOSIGNAL);
#else
                ssize_t n = send(s->tx, block, sizeof(block), MSG_DONTWAIT | MSG_NOSIGNAL);
#endif
                if (n > 0) s->sent += n;
                else check(n < 0 && errno == EAGAIN, "bulk send");
            }
            if (outstanding && fds[at++].revents) {
                ssize_t n = recv(s->rx, sink, sizeof(sink), MSG_DONTWAIT);
#ifdef VERIFY_STREAM_BYTES
                for (ssize_t j = 0; j < n; j += PERIOD) {
                    size_t bytes = n - j > PERIOD ? PERIOD : n - j;
                    check(!memcmp(sink + j, pattern[i] + s->received % PERIOD, bytes),
                          "stream payload mismatch");
                }
#endif
                if (n > 0) s->received += n;
                else check(n < 0 && errno == EAGAIN, "bulk recv");
            }
        }
    }
    worker->finish = now();
    return NULL;
}

static void
bulk(char **args, int duplex, int workers)
{
    struct stream streams[2 * FLOWS] = {0};
    int count = 0;
    for (int i = 0; i < FLOWS; ++i) {
        int client = atoi(args[2*i]), server = atoi(args[2*i+1]);
        streams[count++] = (struct stream){.tx=client, .rx=server};
        if (duplex)
            streams[count++] = (struct stream){.tx=server, .rx=client};
    }
#ifdef VERIFY_STREAM_BYTES
    for (int i = 0; i < count; ++i) {
        uint32_t state = i + 1;
        for (int j = 0; j < PERIOD; ++j) {
            state = state * 1664525u + 1013904223u;
            pattern[i][j] = pattern[i][j + PERIOD] = (char)(state >> 24);
        }
    }
#endif
    /* Both directions of each socket pair stay on one worker. Global
     * stream indices keep the byte patterns distinct across workers. */
    pthread_t threads[FLOWS];
    struct bulk_worker jobs[FLOWS];
    check(!pthread_barrier_init(&ready, NULL, workers + 1), "barrier");
    int width = count / workers;
    for (int i = 0; i < workers; ++i) {
        jobs[i] = (struct bulk_worker){.streams=streams, .begin=i*width, .end=(i+1)*width};
        check(!pthread_create(&threads[i], NULL, pump, &jobs[i]), "thread");
    }
    double start = now(), finish = start;
    for (int i = 0; i < workers; ++i) jobs[i].cutoff = start + 3;
    pthread_barrier_wait(&ready);
    for (int i = 0; i < workers; ++i) {
        check(!pthread_join(threads[i], NULL), "join");
        if (jobs[i].finish > finish) finish = jobs[i].finish;
    }
    check(!pthread_barrier_destroy(&ready), "barrier destroy");
    uint64_t tx = 0, rx = 0;
    for (int i = 0; i < count; ++i) {
        check(streams[i].sent && streams[i].sent == streams[i].received, "stream byte mismatch");
        if (duplex && (i & 1)) rx += streams[i].received;
        else tx += streams[i].received;
    }
    printf("{\"seconds\":%.9f,\"tx\":%llu,\"rx\":%llu}\n", finish-start,
           (unsigned long long)tx, (unsigned long long)rx);
}

struct trial {
    int listener, udp, index;
    struct sockaddr_in local, peer;
    double end;
};

static void *
small(void *arg)
{
    struct trial *t = arg;
    int udp = t->udp >= 0;
    int count = udp ? UDP_TRIALS : TCP_TRIALS;
    uint32_t msg[MESSAGE / 4] = {t->index}, reply[MESSAGE / 4];
    pthread_barrier_wait(&ready);
    for (int i = 0; i < count; ++i) {
        msg[1] = i;
        int sender = t->udp, receiver = t->listener;
        if (!udp) {
            sender = socket(AF_INET, SOCK_STREAM, 0);
            check(sender >= 0, "socket");
            check(!bind(sender, (void *)&t->local, sizeof(t->local)), "bind");
            check(!connect(sender, (void *)&t->peer, sizeof(t->peer)), "connect");
            receiver = accept(t->listener, NULL, NULL);
            check(receiver >= 0, "accept");
        }
        check(send(sender, msg, sizeof(msg), MSG_NOSIGNAL) == MESSAGE, "small send");
        struct sockaddr_in from;
        socklen_t len = sizeof(from);
        check(recvfrom(receiver, reply, sizeof(reply), udp ? MSG_TRUNC : MSG_WAITALL,
                       (void *)&from, &len) == MESSAGE && !memcmp(msg, reply, MESSAGE),
              "small request mismatch");
        if (udp) {
            check(sendto(receiver, reply, MESSAGE, 0, (void *)&from, len) == MESSAGE, "UDP reply");
            check(recv(sender, reply, MESSAGE, MSG_TRUNC) == MESSAGE && !memcmp(msg, reply, MESSAGE),
                  "UDP response mismatch");
        } else {
            close(receiver);
            check(recv(sender, reply, MESSAGE, 0) == 0, "TCP EOF");
            close(sender);
        }
    }
    t->end = now();
    return NULL;
}

static void
mixed(char **args)
{
    pthread_t threads[2 * FLOWS];
    struct trial trial[2 * FLOWS] = {0};
    check(!pthread_barrier_init(&ready, NULL, 2 * FLOWS + 1), "barrier");
    for (int i = 0; i < 2 * FLOWS; ++i) {
        struct trial *t = &trial[i];
        char **pair = args + (i / 2) * 3;
        t->index = i;
        t->listener = atoi(pair[i % 2]);
        t->udp = i % 2 ? atoi(pair[2]) : -1;
        socklen_t len = sizeof(t->peer);
        check(!getsockname(t->listener, (void *)&t->peer, &len), "peer");
        check(!getsockname(atoi(pair[2]), (void *)&t->local, &len), "local");
        t->local.sin_port = 0;
        check(!pthread_create(&threads[i], NULL, small, t), "thread");
    }
    double start = now(), end[2] = {start, start};
    pthread_barrier_wait(&ready);
    for (int i = 0; i < 2 * FLOWS; ++i) {
        check(!pthread_join(threads[i], NULL), "join");
        if (trial[i].end > end[i % 2]) end[i % 2] = trial[i].end;
    }
    printf("{\"seconds\":%.9f,\"tcp\":%d,\"udp\":%d,\"cps\":%.3f,\"udp_rps\":%.3f}\n",
           now()-start, FLOWS*TCP_TRIALS, FLOWS*UDP_TRIALS,
           FLOWS*TCP_TRIALS/(end[0]-start), FLOWS*UDP_TRIALS/(end[1]-start));
}

int
main(int argc, char **argv)
{
    if (argc == 2 + 3*FLOWS && !strcmp(argv[1], "mixed"))
        mixed(argv + 2);
    else if (argc >= 2 && (!strcmp(argv[1], "bulk") || !strcmp(argv[1], "duplex"))) {
        int workers = 1;
        char **pairs = argv + 2;
        if (argc == 4 + 2*FLOWS && !strcmp(argv[2], "--workers")) {
            char *end;
            long n = strtol(argv[3], &end, 10);
            if (*end || n < 1 || n > FLOWS || FLOWS % n) return 2;
            workers = (int)n;
            pairs += 2;
        } else if (argc != 2 + 2*FLOWS) return 2;
        bulk(pairs, !strcmp(argv[1], "duplex"), workers);
    } else return 2;
    return 0;
}
