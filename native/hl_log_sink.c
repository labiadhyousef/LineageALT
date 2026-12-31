#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HL_LOG_SINK_DEFAULT_MAX (16u * 1024u * 1024u)
#define HL_LOG_SINK_BUF_SIZE 8192
#define HL_LOG_SINK_OUT_SIZE 32768

struct out_buf {
    char *data;
    size_t cap;
    size_t len;
    int truncated;
};

static void out_init(struct out_buf *b, char *data, size_t cap) {
    b->data = data;
    b->cap = cap;
    b->len = 0;
    b->truncated = 0;
    if (cap > 0) data[0] = '\0';
}

static void out_char(struct out_buf *b, char c) {
    if (b->len + 1 < b->cap) {
        b->data[b->len++] = c;
        b->data[b->len] = '\0';
    } else {
        b->truncated = 1;
    }
}

static void out_str(struct out_buf *b, const char *s) {
    while (*s) out_char(b, *s++);
}

static void out_escaped(struct out_buf *b, const uint8_t *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c == '\n') {
            out_str(b, "\\n");
        } else if (c == '\r') {
            out_str(b, "\\r");
        } else if (c == '\t') {
            out_str(b, "\\t");
        } else if (c < 0x20 || c == 0x7f) {
            out_str(b, "\\x");
            out_char(b, hex[c >> 4]);
            out_char(b, hex[c & 0x0f]);
        } else {
            out_char(b, (char)c);
        }
    }
}

static uint16_t read_u16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static char priority_letter(uint8_t p) {
    switch (p) {
        case 2: return 'V';
        case 3: return 'D';
        case 4: return 'I';
        case 5: return 'W';
        case 6: return 'E';
        case 7: return 'F';
        default: return '?';
    }
}

/*
 * Decode one logdw datagram from liblog's __android_log_logd_logger.
 *
 * Wire format (packed):
 *   offset 0:  uint8  log_id
 *   offset 1:  uint16 tid (little endian)
 *   offset 3:  uint32 sec (little endian)
 *   offset 7:  uint32 nsec (little endian)
 *   offset 11: uint8  priority
 *   offset 12: tag, NUL terminated
 *   next:      message bytes (trailing NUL stripped)
 *
 * The sender pid does not appear in the payload; it comes from SO_PASSCRED.
 */
static int hl_log_sink_decode(int32_t pid, const uint8_t *buf, size_t len,
                              char *out, size_t outsz) {
    if (!buf || !out || outsz < 2 || len < 14) return -1;
    if (buf[0] > 15) return -1;

    uint16_t tid = read_u16le(buf + 1);
    uint32_t sec = read_u32le(buf + 3);
    uint32_t nsec = read_u32le(buf + 7);
    uint8_t priority = buf[11];

    size_t tag_start = 12;
    size_t tag_end = tag_start;
    while (tag_end < len && buf[tag_end] != '\0') tag_end++;
    if (tag_end >= len) return -1;

    size_t msg_start = tag_end + 1;
    if (msg_start > len) return -1;
    size_t msg_len = len - msg_start;
    if (msg_len > 0 && buf[len - 1] == '\0') msg_len--;

    if (nsec >= 1000000000u) nsec = 0;
    time_t t = (time_t)sec;
    struct tm tm;
    char prefix[128];
    if (gmtime_r(&t, &tm) != NULL) {
        snprintf(prefix, sizeof(prefix),
                 "%02d-%02d %02d:%02d:%02d.%03u %d %u %c ",
                 tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
                 (unsigned)(nsec / 1000000u), (int)pid, (unsigned)tid,
                 priority_letter(priority));
    } else {
        snprintf(prefix, sizeof(prefix), "sec=%u nsec=%u %d %u %c ",
                 (unsigned)sec, (unsigned)nsec, (int)pid, (unsigned)tid,
                 priority_letter(priority));
    }

    struct out_buf b;
    out_init(&b, out, outsz);
    out_str(&b, prefix);
    out_escaped(&b, buf + tag_start, tag_end - tag_start);
    out_str(&b, ": ");
    out_escaped(&b, buf + msg_start, msg_len);
    if (b.truncated) {
        if (b.len >= 4 && b.len + 1 < b.cap) {
            memcpy(b.data + b.len - 4, "...\n", 4);
            b.len = b.len - 4 + 4;
            b.data[b.len] = '\0';
            return (int)b.len;
        }
        return -1;
    }
    out_char(&b, '\n');
    if (b.truncated) return -1;
    return (int)b.len;
}

static int hl_log_sink_append(int fd, size_t *used, size_t max_bytes,
                              const char *line, size_t len) {
    if (!used || !line) return -1;
    if (*used >= max_bytes) return 0;
    if (len > max_bytes - *used) return 0;

    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, line + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    *used += len;
    return 1;
}

static void sink_fatal(const char *what) {
    int saved = errno;
    fprintf(stderr, "[hl_log_sink] FATAL: %s: %s\n", what, strerror(saved));
    fflush(stderr);
}

static void sink_usage(void) {
    fprintf(stderr,
            "usage: hl_log_sink --socket PATH --output PATH [--max-bytes N]\n");
    fflush(stderr);
}

static int sink_main(int argc, char **argv) {
    const char *sock_path = NULL;
    const char *out_path = NULL;
    size_t max_bytes = HL_LOG_SINK_DEFAULT_MAX;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--max-bytes") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long long v;
            errno = 0;
            v = strtoull(argv[++i], &end, 10);
            if (errno != 0 || !end || *end != '\0' || v == 0 ||
                v > (unsigned long long)SIZE_MAX) {
                errno = EINVAL;
                sink_fatal("invalid --max-bytes");
                return 2;
            }
            max_bytes = (size_t)v;
        } else {
            sink_usage();
            return 2;
        }
    }
    if (!sock_path || !out_path) {
        sink_usage();
        return 2;
    }

    int out_fd = open(out_path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (out_fd < 0) {
        sink_fatal("cannot open output file");
        return 1;
    }
    struct stat st;
    if (fstat(out_fd, &st) != 0) {
        sink_fatal("cannot stat output file");
        close(out_fd);
        return 1;
    }
    if (st.st_size < 0) {
        errno = EINVAL;
        sink_fatal("invalid output file size");
        close(out_fd);
        return 1;
    }
    size_t used = (size_t)st.st_size;
    if (used > max_bytes) {
        fprintf(stderr,
                "[hl_log_sink] FATAL: output file is %zu bytes, above cap %zu; refusing to append\n",
                used, max_bytes);
        fflush(stderr);
        close(out_fd);
        return 1;
    }

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        sink_fatal("cannot create logdw socket");
        close(out_fd);
        return 1;
    }
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) != 0) {
        sink_fatal("cannot enable SO_PASSCRED");
        close(fd);
        close(out_fd);
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        sink_fatal("socket path too long");
        close(fd);
        close(out_fd);
        return 1;
    }
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        sink_fatal("cannot bind logdw socket");
        close(fd);
        close(out_fd);
        return 1;
    }
    if (chmod(sock_path, 0222) != 0) {
        sink_fatal("cannot set logdw socket mode");
        close(fd);
        close(out_fd);
        return 1;
    }

    fprintf(stderr,
            "[hl_log_sink] listening on %s output=%s size=%zu cap=%zu\n",
            sock_path, out_path, used, max_bytes);
    fflush(stderr);

    uint8_t buf[HL_LOG_SINK_BUF_SIZE];
    char out[HL_LOG_SINK_OUT_SIZE];
    char cap_notice[160];
    int cap_notified = (used >= max_bytes);
    if (cap_notified) {
        fprintf(stderr,
                "[hl_log_sink] output already at cap (%zu bytes); dropping entries\n",
                max_bytes);
        fflush(stderr);
    }

    for (;;) {
        struct iovec iov;
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        char ctrl[CMSG_SPACE(sizeof(struct ucred))];
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl;
        msg.msg_controllen = sizeof(ctrl);

        ssize_t n = recvmsg(fd, &msg, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            sink_fatal("recvmsg failed");
            close(fd);
            close(out_fd);
            return 1;
        }

        int32_t pid = -1;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL;
             cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET &&
                cm->cmsg_type == SCM_CREDENTIALS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
                struct ucred cred;
                memcpy(&cred, CMSG_DATA(cm), sizeof(cred));
                pid = cred.pid;
                break;
            }
        }

        int out_len;
        if ((msg.msg_flags & MSG_TRUNC) || n < 0) {
            out_len = snprintf(out, sizeof(out),
                               "[hl_log_sink] malformed datagram len=%zd truncated=1\n",
                               n);
        } else {
            out_len = hl_log_sink_decode(pid, buf, (size_t)n, out, sizeof(out));
            if (out_len < 0) {
                out_len = snprintf(out, sizeof(out),
                                   "[hl_log_sink] malformed datagram len=%ld\n",
                                   (long)n);
            }
        }
        if (out_len <= 0) continue;

        int wrote = hl_log_sink_append(out_fd, &used, max_bytes, out,
                                       (size_t)out_len);
        if (wrote < 0) {
            sink_fatal("write to output file failed");
            close(fd);
            close(out_fd);
            return 1;
        }
        if (wrote == 0 && !cap_notified) {
            cap_notified = 1;
            snprintf(cap_notice, sizeof(cap_notice),
                     "[hl_log_sink] log size cap reached (%zu bytes); dropping further entries\n",
                     max_bytes);
            (void)write(STDERR_FILENO, cap_notice, strlen(cap_notice));
        }
    }
}

#ifndef HL_LOG_SINK_TEST
int main(int argc, char **argv) {
    return sink_main(argc, argv);
}
#endif
