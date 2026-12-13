#define _GNU_SOURCE
/* Test traffic endpoints only; no Product packet-domain implementation. */
#include <arpa/inet.h>
#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAGIC 0x53424e31u
#define PORTS 64
#define CASES 16
#define MAXFD 65536
#define SEQS (1u << 27)
#define TUPLES (1u << 19)
#define HIST 10001
typedef struct { uint32_t magic, id, op, size; uint64_t seq; } header;
_Static_assert(sizeof(header) == 24, "wire header size");
static volatile sig_atomic_t stopped;
static void stop_signal(int sig) { (void)sig; stopped = 1; }
static uint64_t now_ns(void) {
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
static void die(const char *what) { perror(what); exit(1); }
static int number(const char *v, int lo, int hi) {
  char *end; long n = strtol(v, &end, 10);
  if (!*v || *end || n < lo || n > hi) { fprintf(stderr, "invalid number: %s\n", v); exit(2); }
  return (int)n;
}
static struct sockaddr_in address(const char *ip, int port) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) { fprintf(stderr, "IPv4 required\n"); exit(2); }
  return a;
}
static header message(int id, int op, uint64_t seq, int size) {
  header h = {htonl(MAGIC), htonl(id), htonl(op), htonl(size), htobe64(seq)}; return h;
}
static int sock(int type) {
  return socket(AF_INET, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
}
static void watch(int ep, int fd, uint32_t events, int index) {
  struct epoll_event e = {.events = events, .data.u32 = (uint32_t)index};
  if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e)) die("epoll add");
}
static void modify(int ep, int fd, uint32_t events, int index) {
  struct epoll_event e = {.events = events, .data.u32 = (uint32_t)index};
  if (epoll_ctl(ep, EPOLL_CTL_MOD, fd, &e)) die("epoll modify");
}

/* One final observation per download socket. The peer observes the sender
 * on the outer leg; the client sees the inner connection, not HEV's fd. */
typedef struct {
  uint64_t samples, retrans, rtt_us, cwnd;
} tcp_summary;
static void observe_tcp(int fd, tcp_summary *s) {
#if defined(__linux__) && defined(TCP_INFO)
  struct tcp_info info = {0};
  socklen_t len = sizeof(info);
  if (!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) &&
      len >= offsetof(struct tcp_info, tcpi_total_retrans) + sizeof(info.tcpi_total_retrans)) {
    s->samples++;
    s->retrans += info.tcpi_total_retrans;
    s->rtt_us += info.tcpi_rtt;
    s->cwnd += info.tcpi_snd_cwnd;
  }
#else
  (void)fd; (void)s;
#endif
}
static void tcp_json(char *buf, size_t size, const tcp_summary *s) {
  if (!s->samples) { snprintf(buf, size, "null"); return; }
  snprintf(buf, size, "{\"samples\":%"PRIu64",\"total_retrans\":%"PRIu64
           ",\"mean_rtt_us\":%.3f,\"mean_snd_cwnd\":%.3f}",
           s->samples, s->retrans, (double)s->rtt_us / s->samples, (double)s->cwnd / s->samples);
}

typedef struct {
  uint64_t tcp_bytes, tcp_requests, udp_bytes, udp_packets, duplicates;
  uint64_t probes, corrupt, epoch;
  tcp_summary tcp;
  uint64_t tcp_download_connections, tcp_echo_connections, tcp_control_requests;
  uint64_t unique_tuples, tuple_overflow, sequence_overflow, malformed, send_errors;
  unsigned char *seen; uint64_t *tuples;
} peer_stats;
typedef struct { header h; size_t used, sent; int op, id, observed; uint64_t epoch; } peer_conn;
static peer_stats peer[CASES];
static void udp_count(int id, uint64_t seq, int bytes, uint64_t key) {
  peer_stats *s = &peer[id];
  if (!s->seen) { s->seen = calloc(SEQS / 8, 1); s->tuples = calloc(TUPLES, 8); if (!s->seen || !s->tuples) die("calloc"); }
  s->udp_packets++; s->udp_bytes += bytes;
  if (seq < SEQS) { unsigned char bit = 1u << (seq & 7); if (s->seen[seq >> 3] & bit) s->duplicates++; s->seen[seq >> 3] |= bit; }
  else s->sequence_overflow++;
  /* Exact tuple set until bounded capacity; report overflow rather than estimate. */
  uint32_t at = (uint32_t)((key * UINT64_C(11400714819323198485)) >> 45);
  if (s->unique_tuples >= TUPLES * 3 / 4) { s->tuple_overflow++; return; }
  while (s->tuples[at] && s->tuples[at] != key) at = (at + 1) & (TUPLES - 1);
  if (!s->tuples[at]) { s->tuples[at] = key; s->unique_tuples++; }
}
/* A single supervised namespace can provide distinct cold TCP destinations
 * without recycling the same four-tuples between measurements. */
static int server(const char *ip, int port, int tcp_ports, int udp_ports) {
  int ep = epoll_create1(EPOLL_CLOEXEC), one = 1;
  if (ep < 0) die("server epoll");
  struct sockaddr_in a = address(ip, port);
  unsigned char listener[MAXFD] = {0};
  for (int i = 0; i < tcp_ports; ++i) {
    int fd = sock(SOCK_STREAM);
    if (fd < 0 || fd >= MAXFD) die("server socket");
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    a.sin_port = htons(port + i);
    if (bind(fd, (void *)&a, sizeof(a)) || listen(fd, 4096)) die("listen");
    listener[fd] = 1;
    watch(ep, fd, EPOLLIN, fd);
  }
  unsigned char udp_fd[MAXFD] = {0}; int udp_port[MAXFD] = {0};
  peer_conn *conn = calloc(MAXFD, sizeof(*conn)); if (!conn) die("calloc");
  for (int p = 0; p < udp_ports; p++) {
    int fd = sock(SOCK_DGRAM); a.sin_port = htons(port + p);
    if (fd < 0 || fd >= MAXFD || bind(fd, (void *)&a, sizeof(a))) die("UDP bind");
    udp_fd[fd] = 1; udp_port[fd] = port + p; watch(ep, fd, EPOLLIN, fd);
  }
  char bulk[65536]; memset(bulk, 0xa5, sizeof(bulk));
  char payload[1200 - sizeof(header)]; memset(payload, 0x5a, sizeof(payload));
  printf("{\"ready\":true,\"bind\":\"%s\",\"port\":%d,\"udp_ports\":%d,\"tcp_ports\":%d}\n",
         ip, port, udp_ports, tcp_ports); fflush(stdout);
  struct epoll_event events[128];
  while (!stopped) {
    int count = epoll_wait(ep, events, 128, 100);
    if (count < 0) { if (errno == EINTR) continue; die("epoll wait"); }
    for (int e = 0; e < count; e++) {
      int fd = (int)events[e].data.u32;
      if (listener[fd]) {
        for (;;) { int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC); if (c < 0) break;
          if (c >= MAXFD) { close(c); continue; } memset(&conn[c], 0, sizeof(conn[c]));
          setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)); watch(ep, c, EPOLLIN, c); }
      } else if (udp_fd[fd]) {
        struct mmsghdr m[32] = {0}; struct iovec io[32]; struct sockaddr_in from[32]; char data[32][2048];
        for (int j = 0; j < 32; j++) { io[j] = (struct iovec){data[j], sizeof(data[j])}; m[j].msg_hdr.msg_iov = &io[j]; m[j].msg_hdr.msg_iovlen = 1; m[j].msg_hdr.msg_name = &from[j]; m[j].msg_hdr.msg_namelen = sizeof(from[j]); }
        int n = recvmmsg(fd, m, 32, MSG_DONTWAIT, NULL);
        for (int j = 0; j < n; j++) {
          if (m[j].msg_len < sizeof(header)) continue;
          header h; memcpy(&h, data[j], sizeof(h)); unsigned id = ntohl(h.id), op = ntohl(h.op);
          if (ntohl(h.magic) != MAGIC || id >= CASES) continue;
          if (op == 'P') { peer[id].probes++; if (sendto(fd, &h, sizeof(h), MSG_DONTWAIT, (void *)&from[j], sizeof(from[j])) < 0) peer[id].send_errors++; }
          else if ((op == 'U' || op == 'B') && !(m[j].msg_hdr.msg_flags & MSG_TRUNC)
                   && ntohl(h.size) == m[j].msg_len) {
            uint64_t key = ((uint64_t)ntohl(from[j].sin_addr.s_addr) << 32) | ((uint64_t)ntohs(from[j].sin_port) << 16) | (unsigned)udp_port[fd];
            static const char zero[1200 - sizeof(header)] = {0};
            if (m[j].msg_len != 1200 ||
                memcmp(data[j] + sizeof(header), op == 'B' ? zero : payload, sizeof(payload)))
              peer[id].corrupt++;
            udp_count(id, be64toh(h.seq), (int)m[j].msg_len, key);
            if (op == 'B' && sendto(fd, &h, sizeof(h), MSG_DONTWAIT,
                                    (void *)&from[j], sizeof(from[j])) != (ssize_t)sizeof(h))
              peer[id].send_errors++;
          } else peer[id].malformed++;
        }
      } else {
        peer_conn *c = &conn[fd]; int close_it = 0;
        if (!c->op) {
          ssize_t n = recv(fd, (char *)&c->h + c->used, sizeof(header) - c->used, 0);
          if (n > 0) c->used += (size_t)n;
          else if (!n || (errno != EAGAIN && errno != EINTR)) close_it = 1;
          if (c->used == sizeof(header)) {
            c->id = (int)ntohl(c->h.id); c->op = (int)ntohl(c->h.op);
            if (ntohl(c->h.magic) != MAGIC || c->id >= CASES || c->id < 0) close_it = 1;
            else {
              if (!c->observed && (c->op == 'D' || c->op == 'E')) {
                c->epoch = peer[c->id].epoch;
                if (c->op == 'D') peer[c->id].tcp_download_connections++;
                else peer[c->id].tcp_echo_connections++;
                c->observed = 1;
              }
              if (c->op == 'E') peer[c->id].tcp_requests++;
              modify(ep, fd, EPOLLOUT | EPOLLRDHUP, fd);
            }
          }
        } else if (c->op == 'D') {
          ssize_t n = send(fd, bulk, sizeof(bulk), MSG_NOSIGNAL);
          if (n > 0) {
            if (c->epoch == peer[c->id].epoch) peer[c->id].tcp_bytes += (uint64_t)n;
            else close_it = 1;
          }
          else if (errno != EAGAIN && errno != EINTR) close_it = 1;
        } else if (c->op == 'E') {
          ssize_t n = send(fd, (char *)&c->h + c->sent, sizeof(header) - c->sent, MSG_NOSIGNAL);
          if (n > 0) c->sent += (size_t)n; else if (errno != EAGAIN && errno != EINTR) close_it = 1;
          if (c->sent == sizeof(header)) { int observed = c->observed; memset(c, 0, sizeof(*c)); c->observed = observed; modify(ep, fd, EPOLLIN, fd); }
        } else if (c->op == 'Q' || c->op == 'R') {
          peer_stats *s = &peer[c->id]; char json[2048], info[256];
          if (c->op == 'R') {
            uint64_t next = s->epoch + 1;
            free(s->seen); free(s->tuples); memset(s, 0, sizeof(*s));
            s->epoch = next;
          }
          s->tcp_control_requests++;
          int len = snprintf(json, sizeof(json), "{\"case_id\":%d,\"tcp_offered_bytes\":%"PRIu64",\"tcp_requests\":%"PRIu64",\"udp_received_bytes\":%"PRIu64",\"udp_received_packets\":%"PRIu64",\"udp_duplicates\":%"PRIu64",\"underlay_unique_tuples\":%"PRIu64",\"tuple_capacity_overflow_packets\":%"PRIu64",\"sequence_overflow_packets\":%"PRIu64",\"malformed\":%"PRIu64",\"send_errors\":%"PRIu64"}\n", c->id,s->tcp_bytes,s->tcp_requests,s->udp_bytes,s->udp_packets,s->duplicates,s->unique_tuples,s->tuple_overflow,s->sequence_overflow,s->malformed,s->send_errors);
          struct rusage usage; getrusage(RUSAGE_SELF, &usage);
          double cpu = usage.ru_utime.tv_sec + usage.ru_utime.tv_usec / 1e6 + usage.ru_stime.tv_sec + usage.ru_stime.tv_usec / 1e6;
          len -= 2; /* replace closing brace/newline with process headroom counters */
          /* A half-closed VPN session may outlive Q. Add live sockets only
           * to this snapshot so another query can't double-count them. */
          tcp_summary snapshot = s->tcp;
          if (snapshot.samples < s->tcp_download_connections) {
            for (int j = 0; j < MAXFD; ++j)
              if (conn[j].op == 'D' && conn[j].id == c->id && conn[j].observed &&
                  conn[j].epoch == s->epoch) observe_tcp(j, &snapshot);
          }
          tcp_json(info, sizeof(info), &snapshot);
          len += snprintf(json + len, sizeof(json) - (size_t)len,
                          ",\"tcp_info\":%s,\"udp_probes_received\":%"PRIu64
                          ",\"payload_corruption\":%"PRIu64, info, s->probes, s->corrupt);
          len += snprintf(json + len, sizeof(json) - (size_t)len, ",\"tcp_download_connections\":%"PRIu64",\"tcp_echo_connections\":%"PRIu64",\"tcp_control_requests\":%"PRIu64, s->tcp_download_connections,s->tcp_echo_connections,s->tcp_control_requests);
          len += snprintf(json + len, sizeof(json) - (size_t)len, ",\"peer_cpu_seconds\":%.6f,\"peer_maxrss_kib\":%ld}\n", cpu, usage.ru_maxrss);
          /* Tiny local control reply; a partial reply is rejected by the caller. */
          if (send(fd, json, (size_t)len, MSG_NOSIGNAL) != len) fprintf(stderr, "query reply incomplete\n");
          close_it = 1;
        } else close_it = 1;
        if (events[e].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) close_it = 1;
        if (close_it) {
          if (c->op == 'D' && c->observed && c->id >= 0 && c->id < CASES &&
              c->epoch == peer[c->id].epoch)
            observe_tcp(fd, &peer[c->id].tcp);
          epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL); close(fd); memset(c, 0, sizeof(*c));
        }
      }
    }
  }
  return 0;
}

typedef struct { int fd, connected, sent, received; uint64_t since, sent_at, fin_at; header h, reply; } client_conn;
typedef struct { uint64_t samples, hist[HIST]; } histogram;
#define INTERVALS 180 /* One second per bin through the maximum client duration. */
typedef struct { pthread_barrier_t ready, start; uint64_t begin, end; } paced_clock;
typedef struct {
  int index, threads, flows, mode, id, port, fixed_port_base, fixed_port_stride, offered_rate, burst_size, tcp_latency_probes; const char *ip; uint64_t begin, end;
  int dst_span, reuse_source;
  uint64_t dst_attempts[PORTS];
  uint64_t series[600], last_progress, max_stall, max_cancel_age, probe_sent, corrupt;
  tcp_summary tcp;
  pid_t tid;
  uint64_t bytes, packets, attempts, completed, errors, timeouts, cancelled, tuples, exhausted;
  uint64_t tcp_download_connections, tcp_probe_connections, tcp_download_streams_with_data;
  uint64_t offered_packets, probe_requests, pacing_cursor, pacing_scheduled, pacing_missed, pacing_capacity_missed;
  uint64_t pacing_behind_events, pacing_max_behind_ns;
  uint64_t burst_ns, first_reply_ns, last_reply_ns;
  int silence_ms;
  histogram latency;
  histogram *connect, *echo; /* Allocated only for tcp-new. */
  uint64_t connect_timeouts, send_timeouts, echo_timeouts;
  int wait_eof;
  uint64_t eof_seen, eof_errors, eof_timeouts, eof_cancelled, eof_ns;
  uint64_t connect_errno[256]; /* Last bin includes out-of-range errors. */
  uint64_t opened[INTERVALS], done[INTERVALS];
  paced_clock *clock;
} worker;
static void record_latency(histogram *h, uint64_t ns) {
  uint64_t bucket = ns / 100000;
  if (bucket >= HIST) bucket = HIST - 1;
  h->hist[bucket]++;
  h->samples++;
}
static void merge(histogram *sum, const histogram *h) {
  sum->samples += h->samples;
  for (int i = 0; i < HIST; i++) sum->hist[i] += h->hist[i];
}
/* Keep events settled in the last epoll turn in the last scheduled bin. */
static unsigned interval(const worker *w, uint64_t at) {
  return (unsigned)(((at < w->end ? at : w->end - 1) - w->begin) / 1000000000);
}
static void pacing_start(worker *w) {
  if (!w->offered_rate) return;
  pthread_barrier_wait(&w->clock->ready);
  pthread_barrier_wait(&w->clock->start);
  w->begin = w->clock->begin; w->end = w->clock->end;
}
/* Global tickets are round-robin across workers. Deadlines are anchored to the
 * shared CLOCK_MONOTONIC begin, not the previous send or worker wakeup.
 * A burst groups global tickets at one deadline; it changes temporal density,
 * not the total target or bounded per-worker send budget. */
static uint64_t pacing_target(const worker *w) {
  uint64_t global = ((w->end - w->begin) * (uint64_t)w->offered_rate + 999999999) / 1000000000;
  return global > (uint64_t)w->index ? (global - 1 - (uint64_t)w->index) / (uint64_t)w->threads + 1 : 0;
}
static uint64_t pacing_next(const worker *w) {
  if (w->pacing_cursor >= pacing_target(w)) return w->end;
  uint64_t ticket = w->pacing_cursor * (uint64_t)w->threads + (uint64_t)w->index;
  ticket = ticket / (uint64_t)w->burst_size * (uint64_t)w->burst_size;
  return w->begin + (ticket * 1000000000 + (uint64_t)w->offered_rate - 1) / (uint64_t)w->offered_rate;
}
static int pacing_take(worker *w, uint64_t now, int limit) {
  if (now < w->begin || now >= w->end) return 0;
  uint64_t elapsed_tickets = (now - w->begin) * (uint64_t)w->offered_rate / 1000000000;
  uint64_t global = elapsed_tickets / (uint64_t)w->burst_size * (uint64_t)w->burst_size + (uint64_t)w->burst_size;
  uint64_t due = global > (uint64_t)w->index ? (global - 1 - (uint64_t)w->index) / (uint64_t)w->threads + 1 : 0;
  uint64_t target = pacing_target(w); if (due > target) due = target;
  if (due <= w->pacing_cursor) return 0;
  uint64_t behind = now - pacing_next(w);
  if (behind > w->pacing_max_behind_ns) w->pacing_max_behind_ns = behind;
  uint64_t count = due - w->pacing_cursor;
  if (count > ((uint64_t)w->burst_size + (uint64_t)w->threads - 1) / (uint64_t)w->threads) w->pacing_behind_events++;
  if (count > (uint64_t)limit) { w->pacing_missed += count - (uint64_t)limit; count = (uint64_t)limit; }
  w->pacing_cursor = due;
  return (int)count;
}
static void pacing_finish(worker *w) {
  if (!w->offered_rate) return;
  w->pacing_scheduled = pacing_target(w);
  w->pacing_missed += w->pacing_scheduled - w->pacing_cursor;
}
static void udp_wait(int probe, uint64_t deadline) {
  uint64_t now = now_ns(); if (now >= deadline) return;
  uint64_t remaining = deadline - now;
  struct timespec timeout = {.tv_sec = (time_t)(remaining / 1000000000), .tv_nsec = (long)(remaining % 1000000000)};
  struct pollfd fd = {.fd = probe, .events = POLLIN};
  if (ppoll(&fd, 1, &timeout, NULL) < 0 && errno != EINTR) die("probe poll");
}
static void connect_error(worker *w, int error) {
  unsigned bin = (unsigned)error;
  ++w->connect_errno[bin < 255 ? bin : 255];
}
static void open_conn(worker *w, int ep, client_conn *c, int i, int probe) {
  memset(c, 0, sizeof(*c)); c->fd = sock(SOCK_STREAM); w->attempts++; c->since = now_ns();
  uint64_t ticket = (w->attempts - 1) * w->threads + w->index;
  int offset = (int)(ticket % w->dst_span);
  w->dst_attempts[offset]++;
  if (w->mode == 1) w->opened[interval(w, c->since)]++;
  if (c->fd < 0) { w->errors++; return; }
  int one = 1; setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  if (w->fixed_port_base) {
    if (w->reuse_source && setsockopt(c->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)))
      die("fixed source reuse");
    int index = probe ? w->threads * w->flows + w->index : w->index * w->flows + i;
    struct sockaddr_in local = address("0.0.0.0", w->fixed_port_base + index * w->fixed_port_stride);
    if (bind(c->fd, (void *)&local, sizeof(local))) { w->errors++; close(c->fd); c->fd = -1; return; }
  }
  c->h = message(w->id, w->mode == 1 || probe ? 'E' : 'D', c->since, sizeof(header));
  struct sockaddr_in a = address(w->ip, w->port + offset);
  if (connect(c->fd, (void *)&a, sizeof(a)) && errno != EINPROGRESS) { connect_error(w, errno); w->errors++; close(c->fd); c->fd = -1; return; }
  watch(ep, c->fd, EPOLLOUT | EPOLLRDHUP, i);
}
static void *tcp_worker(void *arg) {
  worker *w = arg; int ep = epoll_create1(EPOLL_CLOEXEC), total = w->flows + (w->mode == 0 && w->tcp_latency_probes);
  w->tid = gettid();
  client_conn *c = calloc((size_t)total, sizeof(*c)); if (!c || ep < 0) die("client allocation");
  for (int i = 0; i < total; i++) { c[i].fd = -1; if (!w->offered_rate) open_conn(w, ep, &c[i], i, i == w->flows); }
  pacing_start(w);
  uint64_t next_probe = 0; char data[65536], expected[65536]; struct epoll_event events[128];
  memset(expected, 0xa5, sizeof(expected));
  w->last_progress = w->begin;
  while (!stopped && now_ns() < w->end) {
    int wait_ms = 10;
    if (w->offered_rate) {
      int due = pacing_take(w, now_ns(), 16);
      for (int j = 0; j < due; j++) {
        int slot = 0; while (slot < total && c[slot].fd >= 0) slot++;
        if (now_ns() >= w->end) w->pacing_missed++;
        else if (slot == total) { w->pacing_missed++; w->pacing_capacity_missed++; }
        else open_conn(w, ep, &c[slot], slot, 0);
      }
      uint64_t now = now_ns(), next = pacing_next(w);
      wait_ms = next <= now ? 0 : (int)((next - now + 999999) / 1000000);
      if (wait_ms > 10) wait_ms = 10;
    }
    int n = epoll_wait(ep, events, 128, wait_ms);
    if (n < 0 && errno != EINTR) die("client epoll");
    for (int j = 0; j < n; j++) {
      int i = (int)events[j].data.u32, probe = w->mode == 0 && i == w->flows, finish = 0, failed = 0;
      client_conn *s = &c[i]; if (s->fd < 0) continue;
      /* Diagnostic only: after a verified echo, retain the file reference
       * while the kernel processes the peer FIN. Never count EOF as echo. */
      if (s->fin_at) {
        char extra;
        ssize_t got = recv(s->fd, &extra, 1, 0);
        if (got < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (!got) {
          ++w->eof_seen;
          w->eof_ns += now_ns() - s->fin_at;
        } else ++w->eof_errors;
        finish = 1;
      }
      if (!s->connected) { int error = 0; socklen_t len = sizeof(error);
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &error, &len) || error) {
          connect_error(w, error ? error : errno);
          failed = 1;
        }
        else {
          s->connected = 1;
          if (w->mode == 1) record_latency(w->connect, now_ns() - s->since);
          if (w->mode == 0) {
            if (probe) w->tcp_probe_connections++;
            else w->tcp_download_connections++;
          }
        } }
      if (!failed && s->sent < (int)sizeof(header)) {
        ssize_t b = send(s->fd, (char *)&s->h + s->sent, sizeof(header) - (size_t)s->sent, MSG_NOSIGNAL);
        if (b > 0) s->sent += (int)b; else if (errno != EAGAIN && errno != EINTR) failed = 1;
        if (s->sent == (int)sizeof(header)) {
          if (w->mode == 1) s->sent_at = now_ns();
          modify(ep, s->fd, EPOLLIN | EPOLLRDHUP, i);
        }
      }
      if (!finish && !failed && s->sent == (int)sizeof(header) && (events[j].events & EPOLLIN)) {
        ssize_t b = recv(s->fd, w->mode == 0 && !probe ? (void *)data : (char *)&s->reply + s->received,
                         w->mode == 0 && !probe ? sizeof(data) : sizeof(header) - (size_t)s->received, 0);
        if (b > 0) {
          if (w->mode == 0 && !probe) {
            if (w->threads == 1 && w->flows == 1) {
              uint64_t at = now_ns();
              if (at >= w->end) at = w->end - 1;
              w->series[(at - w->begin) / 100000000] += (uint64_t)b;
              uint64_t gap = at - w->last_progress;
              if (gap > w->max_stall) w->max_stall = gap;
              w->last_progress = at;
            }
            if (memcmp(data, expected, (size_t)b)) w->corrupt++;
            w->bytes += (uint64_t)b;
            if (!s->received) { s->received = 1; w->tcp_download_streams_with_data++; }
          }
          else { s->received += (int)b; if (s->received == (int)sizeof(header)) {
            if (memcmp(&s->reply, &s->h, sizeof(header))) failed = 1;
            else {
              uint64_t at = now_ns();
              record_latency(&w->latency, at - s->since);
              if (!probe) {
                record_latency(w->echo, at - s->sent_at);
                w->done[interval(w, at)]++;
                w->completed++; w->bytes += sizeof(header);
                if (w->wait_eof) {
                  if (!shutdown(s->fd, SHUT_WR)) {
                    s->fin_at = at;
                    continue;
                  }
                  ++w->eof_errors;
                }
                finish = 1;
              } else { s->received = 0; next_probe = now_ns() + 20000000; }
            }
          } }
        } else if (!b || (errno != EAGAIN && errno != EINTR)) failed = 1;
      }
      if (events[j].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) failed = !finish;
      if (finish || failed) {
        if (!w->mode && !probe && s->connected) observe_tcp(s->fd, &w->tcp);
        epoll_ctl(ep, EPOLL_CTL_DEL, s->fd, NULL); close(s->fd); s->fd = -1;
        if (failed) w->errors++;
        if (w->mode == 1 && !w->offered_rate) open_conn(w, ep, s, i, 0);
      }
    }
    uint64_t now = now_ns();
    for (int i = 0; i < total; i++) {
      client_conn *s = &c[i]; int probe = w->mode == 0 && i == w->flows;
      if (s->fd < 0) { if (w->mode == 1 && !w->offered_rate) open_conn(w, ep, s, i, 0); continue; }
      if (s->fin_at) {
        if (now - s->fin_at < 1000000000) continue;
        ++w->eof_timeouts;
        epoll_ctl(ep, EPOLL_CTL_DEL, s->fd, NULL);
        close(s->fd);
        s->fd = -1;
        if (!w->offered_rate) open_conn(w, ep, s, i, 0);
        continue;
      }
      if ((w->mode == 1 || probe || !s->connected) && now - s->since > 1000000000 && (!probe || !next_probe)) {
        if (w->mode == 1) {
          if (!s->connected) w->connect_timeouts++;
          else if (s->sent < (int)sizeof(header)) w->send_timeouts++;
          else w->echo_timeouts++;
        }
        epoll_ctl(ep, EPOLL_CTL_DEL, s->fd, NULL); close(s->fd); s->fd = -1; w->timeouts++;
        if (w->mode == 1 && !w->offered_rate) open_conn(w, ep, s, i, 0);
      } else if (probe && next_probe && now >= next_probe) {
        s->since = now; s->sent = 0; next_probe = 0; s->h = message(w->id, 'E', now, sizeof(header)); modify(ep, s->fd, EPOLLOUT | EPOLLRDHUP, i);
      }
    }
  }
  for (int i = 0; i < total; i++) if (c[i].fd >= 0) {
    if (c[i].fin_at) ++w->eof_cancelled;
    else if (w->mode == 1) {
      uint64_t age = now_ns() - c[i].since;
      if (age > w->max_cancel_age) w->max_cancel_age = age;
      w->cancelled++;
    } else if (i < w->flows && c[i].connected) observe_tcp(c[i].fd, &w->tcp);
    close(c[i].fd);
  }
  pacing_finish(w);
  free(c); close(ep); return NULL;
}
/* One syscall, distinct five-tuples, no periodic probe or retry. Echoes
 * identify each delivered payload; RTT includes both policy traversals. */
static void *burst_worker(void *arg) {
  worker *w = arg;
  w->tid = gettid();
  int fd = sock(SOCK_DGRAM);
  struct sockaddr_in local = address("0.0.0.0", w->fixed_port_base);
  if (fd < 0 || bind(fd, (void *)&local, sizeof(local))) die("burst bind");
  struct sockaddr_in to[16];
  struct mmsghdr messages[16] = {0};
  struct iovec io[16];
  char data[16][1200] = {{0}};
  for (int i = 0; i < 16; ++i) {
    to[i] = address(w->ip, w->port + i);
    header h = message(w->id, 'B', i, sizeof(data[i]));
    memcpy(data[i], &h, sizeof(h));
    io[i] = (struct iovec){data[i], sizeof(data[i])};
    messages[i].msg_hdr = (struct msghdr){.msg_name = &to[i], .msg_namelen = sizeof(to[i]),
                                          .msg_iov = &io[i], .msg_iovlen = 1};
  }
  uint64_t wake = now_ns() + (uint64_t)w->silence_ms * 1000000;
  while (!stopped && now_ns() < wake) udp_wait(-1, wake);
  if (stopped || now_ns() >= w->end) { close(fd); return NULL; }
  w->burst_ns = now_ns();
  w->offered_packets = 16;
  int n = sendmmsg(fd, messages, 16, MSG_DONTWAIT | MSG_NOSIGNAL);
  w->packets = w->tuples = n < 0 ? 0 : (uint64_t)n;
  w->bytes = w->packets * sizeof(data[0]);
  w->errors = 16 - w->packets;
  unsigned seen = 0;
  while (!stopped && w->latency.samples < w->packets && now_ns() < w->end) {
    udp_wait(fd, w->end);
    header reply;
    struct sockaddr_in from;
    socklen_t len = sizeof(from);
    ssize_t size = recvfrom(fd, &reply, sizeof(reply), MSG_TRUNC, (void *)&from, &len);
    uint64_t at = now_ns();
    if (size < 0 && (errno == EAGAIN || errno == EINTR)) continue;
    if (size != (ssize_t)sizeof(reply)) { w->errors++; break; }
    uint64_t seq = be64toh(reply.seq);
    if (seq >= w->packets || (seen & (1u << seq)) || memcmp(&reply, data[seq], sizeof(reply))
        || from.sin_addr.s_addr != to[seq].sin_addr.s_addr || from.sin_port != to[seq].sin_port) {
      w->errors++;
      break;
    }
    seen |= 1u << seq;
    if (!w->latency.samples) w->first_reply_ns = at;
    w->last_reply_ns = at;
    record_latency(&w->latency, at - w->burst_ns);
  }
  w->timeouts = w->packets - w->latency.samples;
  close(fd);
  while (!stopped && now_ns() < w->end) udp_wait(-1, w->end);
  return NULL;
}

static void *udp_worker(void *arg) {
  worker *w = arg; int *fds = calloc((size_t)w->flows, sizeof(int)); if (!fds) die("calloc");
  w->tid = gettid();
  unsigned char *used = calloc((size_t)w->flows, 1); if (!used) die("calloc");
  struct sockaddr_in dest = address(w->ip, w->port), local = address("0.0.0.0", 0);
  int probe = sock(SOCK_DGRAM);
  if (probe < 0) die("probe");
  if (w->fixed_port_base) {
    local.sin_port = htons(w->fixed_port_base + (w->threads * w->flows + w->index) * w->fixed_port_stride);
    if (bind(probe, (void *)&local, sizeof(local))) die("probe bind");
  }
  if (connect(probe, (void *)&dest, sizeof(dest))) die("probe");
  /* Capacity cells use all 64 destination ports per source socket,
   * keeping the fd budget independent of thousands of active tuples. */
  int fanout = w->flows > 256 ? PORTS : 1;
  int sockets = (w->flows + fanout - 1) / fanout;
  for (int i = 0; i < sockets; i++) {
    fds[i] = -1;
    if (w->mode == 2) { fds[i] = sock(SOCK_DGRAM); dest.sin_port = htons(w->port + (i + w->index * w->flows) % PORTS);
      if (fds[i] < 0) die("UDP socket");
      if (w->fixed_port_base) {
        local.sin_port = htons(w->fixed_port_base + (w->index * w->flows + i) * w->fixed_port_stride);
        if (bind(fds[i], (void *)&local, sizeof(local))) die("UDP fixed bind");
      }
      if (fanout == 1 && connect(fds[i], (void *)&dest, sizeof(dest))) die("UDP connect");
    }
  }
  char data[16][1200]; struct iovec io[16]; struct mmsghdr msgs[16];
  for (int i = 0; i < 16; i++) { memset(data[i], 0x5a, sizeof(data[i])); io[i] = (struct iovec){data[i], sizeof(data[i])}; memset(&msgs[i], 0, sizeof(msgs[i])); msgs[i].msg_hdr.msg_iov = &io[i]; msgs[i].msg_hdr.msg_iovlen = 1; }
  uint64_t tuple_index = 0, seq = 0, next_probe = 0, probe_since = 0; int fixed = 0;
  int per_thread = 20000 / w->threads;
  pacing_start(w);
  while (!stopped && now_ns() < w->end) {
    int batch = w->offered_rate ? pacing_take(w, now_ns(), 16) : w->mode == 2 ? 16 : 4;
    if (batch && w->offered_rate && now_ns() >= w->end) { w->pacing_missed += (uint64_t)batch; batch = 0; }
    if (batch) {
      int fd, fixed_index = 0;
      if (w->mode == 2) {
        fixed_index = (fixed++) % w->flows;
        fd = fds[fixed_index / fanout];
        if (fanout > 1) {
          dest.sin_port = htons(w->port + fixed_index % PORTS);
          for (int i = 0; i < batch; ++i) {
            msgs[i].msg_hdr.msg_name = &dest;
            msgs[i].msg_hdr.msg_namelen = sizeof(dest);
          }
        }
      }
      else {
        if (tuple_index >= (uint64_t)per_thread * PORTS) { w->exhausted++; break; }
        fd = sock(SOCK_DGRAM); local.sin_port = htons(40000 + w->index * per_thread + tuple_index % per_thread);
        dest.sin_port = htons(w->port + tuple_index / per_thread); tuple_index++; w->attempts++;
        if (fd < 0) { w->errors++; continue; }
        if (bind(fd, (void *)&local, sizeof(local)) || connect(fd, (void *)&dest, sizeof(dest))) { w->errors++; close(fd); continue; }
      }
      for (int i = 0; i < batch; i++) { header h = message(w->id, 'U', (seq + (uint64_t)i) * w->threads + w->index, sizeof(data[i])); memcpy(data[i], &h, sizeof(h)); }
      w->offered_packets += (uint64_t)batch;
      int n = sendmmsg(fd, msgs, (unsigned)batch, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n > 0) { w->packets += (uint64_t)n; w->bytes += (uint64_t)n * sizeof(data[0]);
        if (w->mode == 3 || !used[fixed_index]) { w->tuples++; used[fixed_index] = 1; }
      }
      if (n < batch) w->errors += (uint64_t)(batch - (n < 0 ? 0 : n));
      seq += (uint64_t)batch;
      if (w->mode == 3) close(fd);
    }
    uint64_t now = now_ns();
    if (probe_since) { header reply; ssize_t b = recv(probe, &reply, sizeof(reply), MSG_DONTWAIT);
      if (b == sizeof(reply) && ntohl(reply.magic) == MAGIC && ntohl(reply.op) == 'P' && ntohl(reply.id) == (unsigned)w->id && ntohl(reply.size) == sizeof(reply) && be64toh(reply.seq) == probe_since) { record_latency(&w->latency, now_ns() - probe_since); probe_since = 0; }
      else if (now - probe_since > 1000000000) { w->timeouts++; probe_since = 0; }
    }
    if (!probe_since && now >= next_probe) { header h = message(w->id, 'P', now, sizeof(header));
      w->probe_requests++;
      if (send(probe, &h, sizeof(h), MSG_DONTWAIT) == sizeof(h)) {
        probe_since = now; w->probe_sent++;
      } else w->errors++;
      next_probe = now + 20000000; }
    if (w->offered_rate) {
      uint64_t next = pacing_next(w), probe_next = probe_since ? probe_since + 1000000000 : next_probe;
      if (next > probe_next) next = probe_next;
      if (next > w->end) next = w->end;
      udp_wait(probe, next);
    }
  }
  if (probe_since) w->cancelled++;
  for (int i = 0; i < sockets; i++) if (fds[i] >= 0) close(fds[i]);
  pacing_finish(w);
  free(used); free(fds); close(probe); return NULL;
}
/* Nearest rank; the last bucket is unbounded, never a latency estimate. */
static void percentile(const histogram *w, unsigned rank) {
  uint64_t target = (w->samples * rank + 99) / 100, cumulative = 0;
  for (int i = 0; target && i < HIST - 1; ++i) {
    cumulative += w->hist[i];
    if (cumulative >= target) { printf("%d", (i + 1) * 100); return; }
  }
  printf("null");
}

static void phase(const char *name, const histogram *h) {
  printf(",\"tcp_%s_samples\":%"PRIu64",\"tcp_%s_overflow_samples\":%"PRIu64,
         name, h->samples, name, h->hist[HIST - 1]);
  printf(",\"tcp_%s_p50_upper_us\":", name); percentile(h, 50);
  printf(",\"tcp_%s_p95_upper_us\":", name); percentile(h, 95);
  printf(",\"tcp_%s_p99_upper_us\":", name); percentile(h, 99);
}
static void intervals(const char *name, const uint64_t *values, int ms) {
  printf(",\"tcp_%s_per_interval\":[", name);
  for (int i = 0; i * 1000 < ms; ++i) printf("%s%"PRIu64, i ? "," : "", values[i]);
  printf("]");
}

static int client(int argc, char **argv) {
  int client_port = 0, span = 0, eof_option = 0;
  for (int i = 9; i < argc; ++i) {
    if (strncmp(argv[i], "--", 2)) continue;
    int last = argc;
    argc = i;
    for (; i < last; i += 2) {
      if (i + 1 == last) return 2;
      if (!strcmp(argv[i], "--client-port") && !client_port)
        client_port = number(argv[i+1], 1024, 65534);
      else if (!strcmp(argv[i], "--dst-port-span") && !span)
        span = number(argv[i+1], 1, PORTS);
      else if (!strcmp(argv[i], "--mode") && !strcmp(argv[i+1], "close-eof") && !eof_option)
        eof_option = 1;
      else return 2;
    }
    break;
  }
  if (argc < 9 || argc > 14) { fprintf(stderr, "client IP PORT CASE_ID tcp-fixed|tcp-new|tcp-new-eof|udp-fixed|udp-new|udp-burst MS THREADS FLOWS_PER_THREAD [FIXED_SOURCE_PORT_BASE [FIXED_SOURCE_PORT_STRIDE [OFFERED_RATE [UDP_BURST_SIZE [TCP_LATENCY_PROBES]]]]]\nudp-burst only: ... MS 1 16 [FIXED_SOURCE_PORT_BASE [SILENCE_MS]]\n"); return 2; }
  const char *names[] = {"tcp-fixed", "tcp-new", "udp-fixed", "udp-new", "udp-burst"}; int mode = -1;
  for (int i = 0; i < 5; i++) if (!strcmp(argv[5], names[i])) mode = i;
  int wait_eof = !strcmp(argv[5], "tcp-new-eof");
  if (wait_eof) mode = 1;
  if (mode < 0) return 2;
  if ((span || eof_option) && mode != 1) return 2;
  if (!span) span = 1;
  wait_eof |= eof_option;
  int port = number(argv[3], 1024, mode < 2 ? 65536 - span : 65472), id = number(argv[4], 0, CASES - 1), ms = number(argv[6], 100, mode == 1 ? INTERVALS * 1000 : 60000);
  int threads = number(argv[7], 1, 8), flows = number(argv[8], 1, mode == 2 ? 2048 : 256);
  if (mode == 4 && (threads != 1 || flows != 16 || ms < 1000 || argc > 11)) return 2;
  int silence_ms = mode == 4 && argc == 11 ? number(argv[10], 0, ms - 1) : 300;
  int fixed_port_stride = mode != 4 && argc >= 11 ? number(argv[10], 1, 16) : 1;
  int fixed_port_base = argc >= 10 ? number(argv[9], 0, 65535 - (threads * flows + threads - 1) * fixed_port_stride) : 0;
  if (client_port) {
    if (mode != 0 || threads != 1 || flows != 1 || fixed_port_base ||
        client_port + fixed_port_stride > 65535) return 2;
    fixed_port_base = client_port;
  }
  int offered_rate = argc >= 12 ? number(argv[11], 0, 1000000) : 0;
  int burst_size = argc >= 13 ? number(argv[12], 1, threads * 16) : 1;
  int tcp_latency_probes = argc >= 14 ? number(argv[13], 0, 1) : 1;
  if (argc >= 14 && mode != 0) { fprintf(stderr, "TCP_LATENCY_PROBES requires tcp-fixed\n"); return 2; }
  if (fixed_port_base && fixed_port_base < 1024) return 2;
  if (fixed_port_base && mode != 0 && mode != 2 && mode != 4) return 2;
  if (offered_rate && mode != 1 && mode != 2) { fprintf(stderr, "OFFERED_RATE is supported only for tcp-new (attempts/s) and udp-fixed (payload packets/s)\n"); return 2; }
  if (burst_size > 1 && (!offered_rate || mode != 2)) { fprintf(stderr, "UDP_BURST_SIZE requires paced udp-fixed\n"); return 2; }
  address(argv[2], port); signal(SIGPIPE, SIG_IGN);
  worker *w = calloc((size_t)threads, sizeof(*w)); pthread_t ids[8]; if (!w) die("calloc");
  histogram *phases = NULL;
  if (mode == 1) {
    phases = calloc(2 * ((size_t)threads + 1), sizeof(*phases));
    if (!phases) die("TCP phase histograms");
  }
  struct rusage before, after; getrusage(RUSAGE_SELF, &before); uint64_t begin = now_ns(), end = begin + (uint64_t)ms * 1000000, setup_begin = begin, pacing_setup_ns = 0;
  paced_clock clock;
  if (offered_rate && (pthread_barrier_init(&clock.ready, NULL, (unsigned)threads + 1)
                       || pthread_barrier_init(&clock.start, NULL, (unsigned)threads + 1))) die("pacing barrier");
  for (int i = 0; i < threads; i++) {
    w[i] = (worker){.index=i, .threads=threads, .flows=flows, .mode=mode, .id=id, .port=port,
                    .fixed_port_base=fixed_port_base, .fixed_port_stride=fixed_port_stride, .dst_span=span,
                    .reuse_source=client_port != 0,
                    .offered_rate=offered_rate, .burst_size=burst_size, .silence_ms=silence_ms,
                    .wait_eof=wait_eof, .tcp_latency_probes=tcp_latency_probes, .ip=argv[2], .begin=begin, .end=end,
                    .clock=offered_rate ? &clock : NULL};
    if (phases) {
      w[i].connect = &phases[2 * i];
      w[i].echo = &phases[2 * i + 1];
    }
    if (pthread_create(&ids[i], NULL, mode < 2 ? tcp_worker : mode == 4 ? burst_worker : udp_worker,
                       &w[i])) die("pthread_create");
  }
  if (offered_rate) {
    pthread_barrier_wait(&clock.ready);
    begin = clock.begin = now_ns(); end = clock.end = begin + (uint64_t)ms * 1000000;
    pacing_setup_ns = begin - setup_begin;
    pthread_barrier_wait(&clock.start);
  }
  worker sum = {0};
  if (phases) {
    sum.connect = &phases[2 * threads];
    sum.echo = &phases[2 * threads + 1];
  }
  for (int i = 0; i < threads; i++) { pthread_join(ids[i], NULL);
    sum.tcp.samples += w[i].tcp.samples;
    sum.tcp.retrans += w[i].tcp.retrans;
    sum.tcp.rtt_us += w[i].tcp.rtt_us;
    sum.tcp.cwnd += w[i].tcp.cwnd;
    sum.corrupt += w[i].corrupt;
    sum.probe_sent += w[i].probe_sent;
    if (w[i].max_cancel_age > sum.max_cancel_age) sum.max_cancel_age = w[i].max_cancel_age;
    sum.bytes+=w[i].bytes; sum.packets+=w[i].packets; sum.attempts+=w[i].attempts; sum.completed+=w[i].completed; sum.errors+=w[i].errors; sum.timeouts+=w[i].timeouts; sum.cancelled+=w[i].cancelled; sum.tuples+=w[i].tuples; sum.exhausted+=w[i].exhausted;
    sum.tcp_download_streams_with_data+=w[i].tcp_download_streams_with_data; sum.tcp_download_connections+=w[i].tcp_download_connections; sum.tcp_probe_connections+=w[i].tcp_probe_connections;
    sum.offered_packets+=w[i].offered_packets; sum.probe_requests+=w[i].probe_requests; sum.pacing_scheduled+=w[i].pacing_scheduled; sum.pacing_missed+=w[i].pacing_missed; sum.pacing_capacity_missed+=w[i].pacing_capacity_missed; sum.pacing_behind_events+=w[i].pacing_behind_events;
    if (w[i].pacing_max_behind_ns > sum.pacing_max_behind_ns) sum.pacing_max_behind_ns = w[i].pacing_max_behind_ns;
    merge(&sum.latency, &w[i].latency);
    if (mode == 1) {
      merge(sum.connect, w[i].connect);
      merge(sum.echo, w[i].echo);
      sum.connect_timeouts += w[i].connect_timeouts;
      sum.send_timeouts += w[i].send_timeouts;
      sum.echo_timeouts += w[i].echo_timeouts;
      sum.eof_seen += w[i].eof_seen;
      sum.eof_errors += w[i].eof_errors;
      sum.eof_timeouts += w[i].eof_timeouts;
      sum.eof_cancelled += w[i].eof_cancelled;
      sum.eof_ns += w[i].eof_ns;
      for (int j = 0; j < 256; ++j) sum.connect_errno[j] += w[i].connect_errno[j];
      for (int j = 0; j < span; ++j) sum.dst_attempts[j] += w[i].dst_attempts[j];
      for (int j = 0; j < INTERVALS; j++) {
        sum.opened[j] += w[i].opened[j];
        sum.done[j] += w[i].done[j];
      }
    }
  }
  uint64_t finished = now_ns(); getrusage(RUSAGE_SELF, &after);
  if (offered_rate) { pthread_barrier_destroy(&clock.ready); pthread_barrier_destroy(&clock.start); }
  double cpu = (after.ru_utime.tv_sec-before.ru_utime.tv_sec)+(after.ru_utime.tv_usec-before.ru_utime.tv_usec)/1e6+(after.ru_stime.tv_sec-before.ru_stime.tv_sec)+(after.ru_stime.tv_usec-before.ru_stime.tv_usec)/1e6;
  printf("{\"case\":\"%s\",\"case_id\":%d,\"pid\":%d,\"uid\":%d,\"start_monotonic_ns\":%"PRIu64",\"end_monotonic_ns\":%"PRIu64",\"requested_ms\":%d,\"threads\":%d,\"flows_per_thread\":%d,\"bytes\":%"PRIu64",\"packets\":%"PRIu64",\"attempts\":%"PRIu64",\"completed\":%"PRIu64",\"errors\":%"PRIu64",\"timeouts\":%"PRIu64",\"cancelled_at_deadline\":%"PRIu64",\"input_unique_udp_tuples\":%"PRIu64",\"tuple_space_exhausted\":%"PRIu64",\"latency_samples\":%"PRIu64",\"latency_overflow_samples\":%"PRIu64",\"p99_upper_us\":",names[mode],id,getpid(),getuid(),begin,finished,ms,threads,flows,sum.bytes,sum.packets,sum.attempts,sum.completed,sum.errors,sum.timeouts,sum.cancelled,sum.tuples,sum.exhausted,sum.latency.samples,sum.latency.hist[HIST-1]);
  percentile(&sum.latency, 99);
  printf(",\"destination_port\":%d", port);
  printf(",\"payload_corruption\":%"PRIu64",\"udp_probes_sent\":%"PRIu64, sum.corrupt, sum.probe_sent);
  if (!mode) {
    char info[256];
    tcp_json(info, sizeof(info), &sum.tcp);
    printf(",\"tcp_info\":%s", info);
    if (threads == 1 && flows == 1) {
      uint64_t tail = end - w->last_progress;
      if (tail > w->max_stall) w->max_stall = tail;
      printf(",\"max_stall_ms\":%.6f,\"timeseries_100ms\":[", w->max_stall / 1e6);
      for (int i = 0; i * 100 < ms; ++i) printf("%s%"PRIu64, i ? "," : "", w->series[i]);
      printf("],\"zero_progress_ms_per_second\":[");
      for (int sec = 0; sec * 1000 < ms; ++sec) {
        int zero = 0;
        for (int j = sec * 10; j < sec * 10 + 10 && j * 100 < ms; ++j)
          if (!w->series[j]) zero += ms - j * 100 < 100 ? ms - j * 100 : 100;
        printf("%s%d", sec ? "," : "", zero);
      }
      printf("]");
    }
  }
  printf(",\"p50_upper_us\":"); percentile(&sum.latency, 50);
  printf(",\"p95_upper_us\":"); percentile(&sum.latency, 95);
  if (mode == 1) {
    printf(",\"dst_port_span\":%d,\"tcp_max_cancel_age_ns\":%"PRIu64, span, sum.max_cancel_age);
    printf(",\"tcp_attempts_per_port\":[");
    for (int i = 0; i < span; ++i) printf("%s%"PRIu64, i ? "," : "", sum.dst_attempts[i]);
    printf("]");
    printf(",\"tcp_connect_timeouts\":%"PRIu64",\"tcp_send_timeouts\":%"PRIu64
           ",\"tcp_echo_timeouts\":%"PRIu64",\"tcp_inflight_at_deadline\":%"PRIu64,
           sum.connect_timeouts, sum.send_timeouts, sum.echo_timeouts, sum.cancelled);
    printf(",\"tcp_wait_eof\":%s,\"tcp_eof_seen\":%"PRIu64",\"tcp_eof_errors\":%"PRIu64
           ",\"tcp_eof_timeouts\":%"PRIu64",\"tcp_eof_cancelled\":%"PRIu64",\"tcp_eof_ns\":%"PRIu64,
           wait_eof ? "true" : "false", sum.eof_seen, sum.eof_errors,
           sum.eof_timeouts, sum.eof_cancelled, sum.eof_ns);
    printf(",\"tcp_connect_errno\":{");
    int comma = 0;
    for (int i = 0; i < 256; ++i) if (sum.connect_errno[i]) {
      printf("%s\"%d\":%"PRIu64, comma ? "," : "", i, sum.connect_errno[i]);
      comma = 1;
    }
    printf("}");
    phase("connect", sum.connect);
    phase("echo", sum.echo);
    intervals("attempts", sum.opened, ms);
    intervals("completed", sum.done, ms);
    free(phases);
  }
  if (mode == 4) printf(",\"silence_ms\":%d", silence_ms);
  if (mode == 4)
    printf(",\"burst_ns\":%"PRIu64",\"first_reply_ns\":%"PRIu64",\"last_reply_ns\":%"PRIu64,
           w[0].burst_ns, w[0].first_reply_ns, w[0].last_reply_ns);
  printf(",\"burst_size\":%d", mode == 4 ? 16 : burst_size);
  printf(",\"tcp_latency_probes\":%s,\"tcp_download_connections\":%"PRIu64",\"tcp_probe_connections\":%"PRIu64, mode == 0 && tcp_latency_probes ? "true" : "false",sum.tcp_download_connections,sum.tcp_probe_connections);
  printf(",\"tcp_download_streams_with_data\":%"PRIu64,sum.tcp_download_streams_with_data);
  printf(",\"worker_tids\":[");
  for (int i = 0; i < threads; i++) printf("%s%d", i ? "," : "", (int)w[i].tid);
  printf("]");
  printf(",\"generator_cpu_seconds\":%.6f,\"generator_maxrss_kib\":%ld,\"fixed_source_port_base\":%d,\"fixed_source_port_stride\":%d,\"offered_rate\":%d,\"offered_rate_unit\":\"%s\",\"offered_packets\":%"PRIu64",\"udp_send_errors\":%"PRIu64",\"offered_connections\":%"PRIu64",\"probe_requests\":%"PRIu64",\"pacing_scheduled\":%"PRIu64",\"pacing_missed\":%"PRIu64",\"pacing_capacity_missed\":%"PRIu64",\"pacing_behind_events\":%"PRIu64",\"pacing_max_behind_ns\":%"PRIu64",\"pacing_setup_ns\":%"PRIu64"}\n",cpu,after.ru_maxrss,fixed_port_base,fixed_port_stride,offered_rate,mode == 2 ? "payload_packets_per_second" : mode == 1 ? "connection_attempts_per_second" : "unsupported",sum.offered_packets,sum.offered_packets-sum.packets,mode < 2 ? sum.attempts : 0,sum.probe_requests,sum.pacing_scheduled,sum.pacing_missed,sum.pacing_capacity_missed,sum.pacing_behind_events,sum.pacing_max_behind_ns,pacing_setup_ns); free(w); return 0;
}
typedef struct {
  uint64_t user, system, rss, start;
  int cpu;
  char state;
} proc_sample;

static proc_sample read_stat(const char *path) {
  char line[4096], *save = NULL;
  FILE *f = fopen(path, "r");
  if (!f || !fgets(line, sizeof(line), f)) die(path);
  fclose(f);
  char *p = strrchr(line, ')');
  if (!p || p[1] != ' ') { errno = EINVAL; die(path); }
  proc_sample sample = {0};
  int field = 3;
  for (char *v = strtok_r(p + 2, " ", &save); v; v = strtok_r(NULL, " ", &save), field++) {
    if (field == 3) sample.state = *v;
    if (field != 14 && field != 15 && field != 22 && field != 24 && field != 39) continue;
    char *end;
    errno = 0;
    uint64_t value = strtoull(v, &end, 10);
    if (errno || *end || *v == '-') { errno = EINVAL; die(path); }
    if (field == 14) sample.user = value;
    if (field == 15) sample.system = value;
    if (field == 22) sample.start = value;
    if (field == 24) sample.rss = value;
    if (field == 39) { sample.cpu = (int)value; return sample; }
  }
  errno = EINVAL;
  die(path);
  return sample;
}

static int monitor(int pid, int ms, int interval_us, int cpus) {
  uint64_t end = now_ns() + (uint64_t)ms * 1000000;
  char path[128];
  long hz = sysconf(_SC_CLK_TCK), pages = sysconf(_SC_PAGESIZE);
  while (!stopped && now_ns() < end) {
    uint64_t begin = now_ns();
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    proc_sample process = read_stat(path);
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *d = opendir(path);
    if (!d) die(path);
    printf("{\"monotonic_ns\":%"PRIu64",\"clock_ticks\":%ld,\"page_size\":%ld,\"pid\":%d,"
           "\"utime\":%"PRIu64",\"stime\":%"PRIu64",\"start_ticks\":%"PRIu64",\"threads\":[",
           begin, hz, pages, pid, process.user, process.system, process.start);
    int comma = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
      if (e->d_name[0] == '.') continue;
      snprintf(path, sizeof(path), "/proc/%d/task/%.20s/stat", pid, e->d_name);
      proc_sample t = read_stat(path);
      printf("%s{\"tid\":%s,\"utime\":%"PRIu64",\"stime\":%"PRIu64",\"rss_pages\":%"PRIu64
             ",\"start_ticks\":%"PRIu64",\"last_cpu\":%d,\"state\":\"%c\"}",
             comma ? "," : "", e->d_name, t.user, t.system, t.rss, t.start, t.cpu, t.state);
      comma = 1;
    }
    closedir(d);
    if (cpus) {
      printf("],\"cpu_khz\":[");
      for (int cpu = 0; cpu < cpus; ++cpu) {
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu);
        FILE *freq = fopen(path, "r");
        unsigned khz = 0;
        if (!freq || fscanf(freq, "%u", &khz) != 1) die(path);
        fclose(freq);
        printf("%s%u", cpu ? "," : "", khz);
      }
    }
    printf("],\"read_end_ns\":%"PRIu64"}\n", now_ns());
    fflush(stdout);
    usleep(interval_us);
  }
  return 0;
}
/* Query from inside an owned network namespace, outside the measured path. */
static int query(const char *ip, int port, int id, const char *op) {
  if (strcmp(op, "Q") && strcmp(op, "R")) return 2;
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_in a = address(ip, port);
  struct timeval timeout = {.tv_sec = 2};
  if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))
      || setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))
      || connect(fd, (void *)&a, sizeof(a))) die("peer connect");
  header h = message(id, *op, 0, sizeof(header));
  if (send(fd, &h, sizeof(h), MSG_NOSIGNAL) != (ssize_t)sizeof(h)) die("peer request");
  FILE *reply = fdopen(fd, "r");
  char json[4096];
  if (!reply || !fgets(json, sizeof(json), reply) || !strchr(json, '\n')) die("peer reply");
  fputs(json, stdout);
  fclose(reply);
  return 0;
}

static int cli(int argc, char **argv) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  if (strlen(argv[2]) >= sizeof(a.sun_path)) return 2;
  strcpy(a.sun_path, argv[2]);
  struct timeval timeout = {.tv_sec = 3};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  if (fd < 0 || connect(fd, (void *)&a, sizeof(a))) die("CLI connect");
  /* Up to four Pixel owners each report a full 8192-entry flow table. */
  const size_t capacity = 96 * 1024 * 1024;
  char *all = calloc(capacity, 1), chunk[65536]; size_t used = 0; int sent = 0, telnet = 0, verb = 0;
  if (!all) die("calloc");
  while (!stopped) {
    size_t scan = used > 16 ? used - 16 : 0;
    ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
    if (n <= 0) { fprintf(stderr,"CLI ended before completion marker\n"); free(all); close(fd); return 1; }
    for (ssize_t i = 0; i < n; i++) {
      unsigned char byte = (unsigned char)chunk[i];
      if (telnet == 2) {
        /* Decline optional terminal features immediately, rather than waiting
         * for VPP's negotiation timeout before the first safe prompt. */
        if (verb == 251 || verb == 253) {
          unsigned char reply[3] = {255, verb == 251 ? 254 : 252, byte};
          if (send(fd, reply, sizeof(reply), MSG_NOSIGNAL) != sizeof(reply)) die("CLI negotiation");
        }
        telnet = 0;
      } else if (telnet == 1) {
        if (byte >= 251 && byte <= 254) { verb = byte; telnet = 2; }
        else telnet = 0;
      } else if (byte == 255) telnet = 1;
      if (chunk[i] == '\r') continue;
      if (used + 1 >= capacity) { fprintf(stderr,"CLI reply too large\n"); free(all); close(fd); return 1; }
      all[used++] = chunk[i] ? chunk[i] : '?';
    }
    if (!sent && strstr(all, "vpp# ")) {
      if (dprintf(fd, "\nset terminal pager off\n") < 0) die("CLI write");
      for (int i = 3; i < argc; i++) if (dprintf(fd, "%s\n", argv[i]) < 0) die("CLI write");
      if (dprintf(fd, "echo BENCHCLI_DONE\n") < 0) die("CLI write");
      sent = 1;
    }
    if (strstr(all + scan, "\nBENCHCLI_DONE\n")) {
      /* Close the completed diagnostic socket directly; no netcat idle timeout. */
      fwrite(all, 1, used, stdout); free(all); close(fd); return 0;
    }
  }
  free(all); close(fd); return 1;
}
int main(int argc,char **argv) {
  signal(SIGINT,stop_signal); signal(SIGTERM,stop_signal); signal(SIGPIPE,SIG_IGN);
  if(argc>=2 && !strcmp(argv[1],"client"))return client(argc,argv);
  if (argc >= 4 && argc <= 6 && !strcmp(argv[1], "server")) {
    int udp_ports = argc == 6 ? number(argv[5], PORTS, 1024) : PORTS;
    return server(argv[2], number(argv[3], 1024, 65536 - udp_ports),
                  argc >= 5 ? number(argv[4], 1, PORTS) : 1, udp_ports);
  }
  if (argc >= 4 && argc <= 6 && !strcmp(argv[1], "monitor"))
    return monitor(number(argv[2], 1, 10000000), number(argv[3], 100, 185000),
                   argc >= 5 ? number(argv[4], 1000, 200000) : 200000,
                   argc == 6 ? number(argv[5], 1, 1024) : 0);
  if (argc == 6 && !strcmp(argv[1], "query"))
    return query(argv[2], number(argv[3], 1024, 65472), number(argv[4], 0, CASES-1), argv[5]);
  if(argc>=4 && !strcmp(argv[1],"cli"))return cli(argc,argv);
  fprintf(stderr,"server BIND_IP PORT [TCP_PORT_COUNT [UDP_PORT_COUNT]] | query IP PORT CASE_ID Q|R | client IP PORT CASE_ID CASE MS THREADS FLOWS [OPTIONS] [--client-port P | --dst-port-span N] [--mode close-eof] | monitor PID MS [INTERVAL_US [CPU_COUNT]] | cli SOCKET COMMAND...\n");return 2;
}
