/* Phase 2 Android L3 probe: connect-timing and echo-stream client (TCP/UDP). */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now_ms (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int open_sock (const char *proto, const char *ip, int port, double *ms, int *err)
{
  int tcp = strcmp (proto, "tcp") == 0;
  int fd = socket (AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
  if (fd < 0)
    {
      *ms = 0.0;
      *err = errno;
      return -1;
    }
  struct sockaddr_in sa;
  memset (&sa, 0, sizeof sa);
  sa.sin_family = AF_INET;
  sa.sin_port = htons (port);
  if (inet_pton (AF_INET, ip, &sa.sin_addr) != 1)
    {
      *ms = 0.0;
      *err = EINVAL;
      close (fd);
      return -1;
    }
  double t0 = now_ms ();
  int rc;
  if (tcp)
    {
      /* bounded blocking connect (3 s) so DROP surfaces as timeout */
      struct timeval tv = { 3, 0 };
      setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
  rc = connect (fd, (struct sockaddr *) &sa, sizeof sa);
  *ms = now_ms () - t0;
  *err = rc == 0 ? 0 : errno;
  if (rc != 0)
    {
      close (fd);
      return -1;
    }
  return fd;
}

static int serve_mode (int port)
{
  int ls = socket (AF_INET, SOCK_STREAM, 0), us = socket (AF_INET, SOCK_DGRAM, 0), one = 1;
  setsockopt (ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in sa;
  memset (&sa, 0, sizeof sa);
  sa.sin_family = AF_INET;
  sa.sin_port = htons (port);
  if (bind (ls, (struct sockaddr *) &sa, sizeof sa) || bind (us, (struct sockaddr *) &sa, sizeof sa) || listen (ls, 8))
    {
      perror ("bind");
      return 1;
    }
  struct pollfd pf[10];
  int n = 2;
  pf[0] = (struct pollfd) { ls, POLLIN, 0 };
  pf[1] = (struct pollfd) { us, POLLIN, 0 };
  char buf[2048];
  printf ("{\"serve\":\"ready\",\"port\":%d}\n", port);
  fflush (stdout);
  for (;;)
    {
      pf[0].events = n < 10 ? POLLIN : 0;
      if (poll (pf, n, -1) < 0)
        continue;
      if (pf[0].revents & POLLIN && n < 10)
        {
          int c = accept (ls, NULL, NULL);
          if (c >= 0)
            {
              pf[n++] = (struct pollfd) { c, POLLIN, 0 };
              printf ("{\"t\":%.3f,\"proto\":\"tcp\",\"event\":\"accept\"}\n", now_ms ());
            }
        }
      if (pf[1].revents & POLLIN)
        {
          struct sockaddr_in pa;
          socklen_t pl = sizeof pa;
          ssize_t r = recvfrom (us, buf, sizeof buf, 0, (struct sockaddr *) &pa, &pl);
          if (r >= 6)
            {
              uint32_t be;
              memcpy (&be, buf + 2, 4);
              printf ("{\"t\":%.3f,\"proto\":\"udp\",\"seq\":%u}\n", now_ms (), ntohl (be));
              sendto (us, buf, r, 0, (struct sockaddr *) &pa, pl);
              fflush (stdout);
            }
        }
      for (int i = 2; i < n; i++)
        if (pf[i].revents & (POLLIN | POLLHUP | POLLERR))
          {
            ssize_t r = recv (pf[i].fd, buf, sizeof buf, 0);
            if (r <= 0)
              {
                printf ("{\"t\":%.3f,\"proto\":\"tcp\",\"event\":\"close\"}\n", now_ms ());
                fflush (stdout);
                close (pf[i].fd);
                pf[i] = pf[--n];
                i--;
                continue;
              }
            if (r >= 6)
              {
                uint32_t be;
                memcpy (&be, buf + 2, 4);
                printf ("{\"t\":%.3f,\"proto\":\"tcp\",\"seq\":%u}\n", now_ms (), ntohl (be));
                fflush (stdout);
              }
            send (pf[i].fd, buf, r, MSG_NOSIGNAL);
          }
    }
}

int main (int argc, char **argv)
{
  if (argc == 3 && strcmp (argv[1], "serve") == 0)
    return serve_mode (atoi (argv[2]));
  if (argc < 5 || (strcmp (argv[1], "conn") != 0 && argc < 7))
    {
      fprintf (stderr, "usage: probe conn proto ip port | stream proto ip port count interval_ms [rcv_ms]\n");
      return 2;
    }
  const char *mode = argv[1], *proto = argv[2], *ip = argv[3];
  int port = atoi (argv[4]);
  double ms;
  int err;
  int fd = open_sock (proto, ip, port, &ms, &err);
  if (strcmp (mode, "conn") == 0)
    {
      if (fd >= 0 && strcmp (proto, "udp") == 0)
        {
          /* connected UDP: send one datagram and wait for echo or ICMP error */
          char msg[16] = { 0xA5, 0x5A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
          double t0 = now_ms ();
          send (fd, msg, sizeof msg, 0);
          struct pollfd p = { fd, POLLIN, 0 };
          int pr = poll (&p, 1, 1500);
          char buf[64];
          ssize_t n = pr > 0 ? recv (fd, buf, sizeof buf, 0) : -1;
          int e = pr > 0 ? (n < 0 ? errno : 0) : ETIMEDOUT;
          printf ("{\"mode\":\"conn\",\"proto\":\"udp\",\"ok\":%d,\"errno\":%d,\"ms\":%.3f}\n", n >= 0, e,
                  now_ms () - t0);
          return 0;
        }
      printf ("{\"mode\":\"conn\",\"proto\":\"%s\",\"ok\":%d,\"errno\":%d,\"ms\":%.3f}\n", proto, fd >= 0, err, ms);
      return 0;
    }
  if (fd < 0)
    {
      printf ("{\"mode\":\"stream\",\"connect_errno\":%d,\"ms\":%.3f}\n", err, ms);
      return 1;
    }
  int count = atoi (argv[5]);
  int interval = atoi (argv[6]);
  int rcv = argc > 7 ? atoi (argv[7]) : 400;
  char msg[100], buf[256];
  for (int i = 1; i <= count; i++)
    {
      memset (msg, 0xC3, sizeof msg);
      msg[0] = (char) 0xA5;
      msg[1] = (char) 0x5A;
      uint32_t be = htonl ((uint32_t) i);
      memcpy (msg + 2, &be, 4);
      double t0 = now_ms ();
      ssize_t s = send (fd, msg, sizeof msg, MSG_NOSIGNAL);
      int e = s < 0 ? errno : 0;
      int got = 0;
      if (s >= 0)
        {
          struct pollfd p = { fd, POLLIN, 0 };
          int pr = poll (&p, 1, rcv);
          if (pr > 0)
            {
              ssize_t n = recv (fd, buf, sizeof buf, 0);
              if (n > 0)
                got = 1;
              else
                e = n == 0 ? ECONNRESET : errno;
            }
          else
            e = ETIMEDOUT;
        }
      printf ("{\"seq\":%d,\"ok\":%d,\"errno\":%d,\"ms\":%.3f}\n", i, got, e, now_ms () - t0);
      fflush (stdout);
      usleep ((useconds_t) interval * 1000);
    }
  return 0;
}
