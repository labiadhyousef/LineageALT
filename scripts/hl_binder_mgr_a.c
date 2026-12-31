/*
 * hl_binder_mgr_a.c - Helper A for the private second BinderFS probe.
 *
 * This helper does only these actions:
 *   1. opens the device path given on the command line;
 *   2. mmaps Binder;
 *   3. becomes context manager with BINDER_SET_CONTEXT_MGR_EXT;
 *   4. enters the Binder looper once;
 *   5. serves the small registry protocol below until the 20 s alarm fires.
 *
 * It never references the host /dev/binder path.
 *
 * Registry protocol on handle 0 (synchronous transactions):
 *   code 1 ADD:  payload = service name; reply = uint32 token (0x12345678)
 *   code 2 FIND: payload = service name; reply = uint32 token; 0 = not found
 *   code 3 CALL: payload contains uint32 token; reply = uint32 result (0x5a78062a)
 */

#include "hl_binder_common.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef FLAT_BINDER_FLAG_TXN_SECURITY_CTX
#define FLAT_BINDER_FLAG_TXN_SECURITY_CTX 0x1000
#endif

struct a_binder_transaction_data_secctx {
    struct binder_transaction_data transaction_data;
    binder_uintptr_t secctx;
};

#define A_BR_TRANSACTION_SEC_CTX \
    _IOR('r', 2, struct a_binder_transaction_data_secctx)

#define A_VM_SIZE (1024 * 1024)
#define A_MAX_SERVICES 8
#define A_NAME_MAX 128
#define A_READ_BUF_SIZE 65536
#define A_WRITE_BUF_SIZE 1024
#define A_SERVICE_TOKEN 0x12345678u
#define A_CALL_RESULT 0x5a78062au
#define A_TXN_ADD 1u
#define A_TXN_FIND 2u
#define A_TXN_CALL 3u
#define A_ALARM_SECONDS 20

struct a_service {
    char name[A_NAME_MAX];
    uint32_t token;
};

static struct a_service g_services[A_MAX_SERVICES];
static size_t g_service_count;
static volatile sig_atomic_t g_stop;
static uint8_t g_read_buf[A_READ_BUF_SIZE] __attribute__((aligned(8)));
static uint8_t g_write_buf[A_WRITE_BUF_SIZE] __attribute__((aligned(8)));

static void a_on_alarm(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int a_open_binder(const char *path)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "MGR_A_ERR open device=%s errno=%d (%s)\n",
                path, errno, strerror(errno));
    }
    return fd;
}

static int a_mmap_binder(int fd)
{
    void *p = mmap(NULL, A_VM_SIZE, PROT_READ,
                   MAP_PRIVATE | MAP_NORESERVE, fd, 0);
    if (p == MAP_FAILED) {
        fprintf(stderr, "MGR_A_ERR mmap errno=%d (%s)\n",
                errno, strerror(errno));
        return -1;
    }
    return 0;
}

static int a_become_manager(int fd)
{
    struct flat_binder_object obj;

    memset(&obj, 0, sizeof(obj));
    obj.flags = FLAT_BINDER_FLAG_TXN_SECURITY_CTX;

    if (ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &obj) != 0) {
        fprintf(stderr, "MGR_A_ERR set_context_mgr_ext errno=%d (%s)\n",
                errno, strerror(errno));
        return -1;
    }
    return 0;
}

static void a_read_domain(char *out, size_t out_sz)
{
    int fd;
    ssize_t n;
    char buf[256];
    char *nl;

    snprintf(out, out_sz, "unknown");

    fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }

    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return;
    }

    buf[n] = '\0';
    nl = strchr(buf, '\n');
    if (nl != NULL) {
        *nl = '\0';
    }
    if (buf[0] == '\0') {
        return;
    }

    snprintf(out, out_sz, "%s", buf);
}

static int a_write_commands(int fd, const void *buf, size_t size)
{
    struct binder_write_read bwr;

    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = (binder_size_t)size;
    bwr.write_consumed = 0;
    bwr.write_buffer = (binder_uintptr_t)(uintptr_t)buf;
    bwr.read_size = 0;
    bwr.read_consumed = 0;
    bwr.read_buffer = 0;

    if (ioctl(fd, BINDER_WRITE_READ, &bwr) < 0) {
        fprintf(stderr, "MGR_A_ERR write_commands errno=%d (%s)\n",
                errno, strerror(errno));
        return -1;
    }

    if (bwr.write_consumed != (binder_size_t)size) {
        fprintf(stderr, "MGR_A_ERR short write consumed=%llu size=%zu\n",
                (unsigned long long)bwr.write_consumed, size);
        return -1;
    }
    return 0;
}

static int a_send_reply(int fd, const struct binder_transaction_data *in,
                        const void *payload, size_t payload_size)
{
    size_t off = 0;
    uint32_t cmd;
    binder_uintptr_t free_ptr;
    struct binder_transaction_data out;

    if (4 + sizeof(out) + 4 + sizeof(free_ptr) > sizeof(g_write_buf)) {
        fprintf(stderr, "MGR_A_ERR reply buffer too small\n");
        return -1;
    }

    free_ptr = in->data.ptr.buffer;

    memset(&out, 0, sizeof(out));
    out.code = in->code;
    out.data_size = (binder_size_t)payload_size;
    out.offsets_size = 0;
    out.data.ptr.buffer = (binder_uintptr_t)(uintptr_t)payload;
    out.data.ptr.offsets = 0;

    cmd = (uint32_t)BC_REPLY;
    memcpy(g_write_buf + off, &cmd, sizeof(cmd));
    off += sizeof(cmd);
    memcpy(g_write_buf + off, &out, sizeof(out));
    off += sizeof(out);

    cmd = (uint32_t)BC_FREE_BUFFER;
    memcpy(g_write_buf + off, &cmd, sizeof(cmd));
    off += sizeof(cmd);
    memcpy(g_write_buf + off, &free_ptr, sizeof(free_ptr));
    off += sizeof(free_ptr);

    return a_write_commands(fd, g_write_buf, off);
}

static int a_name_from_payload(const struct binder_transaction_data *tr,
                               char *out, size_t out_sz)
{
    const uint8_t *p;
    size_t n;
    size_t start;
    size_t end;
    size_t len;

    if (tr->data_size == 0) {
        return -1;
    }

    p = (const uint8_t *)(uintptr_t)tr->data.ptr.buffer;
    n = (size_t)tr->data_size;

    start = 0;
    while (start < n && (p[start] < 0x20 || p[start] > 0x7e)) {
        start++;
    }
    if (start >= n) {
        return -1;
    }

    end = start;
    while (end < n && p[end] >= 0x20 && p[end] <= 0x7e) {
        end++;
    }

    len = end - start;
    if (len == 0 || len >= out_sz) {
        return -1;
    }

    memcpy(out, p + start, len);
    out[len] = '\0';
    return 0;
}

static struct a_service *a_find_service(const char *name)
{
    size_t i;

    for (i = 0; i < g_service_count; i++) {
        if (strcmp(g_services[i].name, name) == 0) {
            return &g_services[i];
        }
    }
    return NULL;
}

static struct a_service *a_add_service(const char *name)
{
    struct a_service *s;

    s = a_find_service(name);
    if (s != NULL) {
        return s;
    }
    if (g_service_count >= A_MAX_SERVICES) {
        return NULL;
    }

    s = &g_services[g_service_count++];
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->token = A_SERVICE_TOKEN;
    return s;
}

static int a_payload_has_token(const struct binder_transaction_data *tr,
                               uint32_t want)
{
    const uint8_t *p;
    size_t n;
    size_t i;

    if (tr->data_size < sizeof(want)) {
        return 0;
    }

    p = (const uint8_t *)(uintptr_t)tr->data.ptr.buffer;
    n = (size_t)tr->data_size;

    for (i = 0; i + sizeof(want) <= n; i++) {
        uint32_t v;
        memcpy(&v, p + i, sizeof(v));
        if (v == want) {
            return 1;
        }
    }
    return 0;
}

static int a_handle_transaction(int fd,
                                const struct binder_transaction_data *tr)
{
    uint32_t reply = 0;

    switch (tr->code) {
    case A_TXN_ADD: {
        char name[A_NAME_MAX];
        struct a_service *s = NULL;

        if (a_name_from_payload(tr, name, sizeof(name)) == 0) {
            s = a_add_service(name);
        }
        reply = (s != NULL) ? s->token : 0;
        break;
    }
    case A_TXN_FIND: {
        char name[A_NAME_MAX];
        struct a_service *s = NULL;

        if (a_name_from_payload(tr, name, sizeof(name)) == 0) {
            s = a_find_service(name);
        }
        reply = (s != NULL) ? s->token : 0;
        break;
    }
    case A_TXN_CALL:
        if (tr->data_size == 0 ||
            a_payload_has_token(tr, A_SERVICE_TOKEN)) {
            reply = A_CALL_RESULT;
        } else {
            reply = 0;
        }
        break;
    default:
        reply = 0;
        break;
    }

    return a_send_reply(fd, tr, &reply, sizeof(reply));
}

static int serve_forever(int fd)
{
    /* Enter the looper exactly once, here. main() must not call this again. */
    if (hl_enter_looper(fd) != 0) {
        fprintf(stderr, "MGR_A_ERR enter_looper errno=%d (%s)\n",
                errno, strerror(errno));
        return -1;
    }

    while (!g_stop) {
        struct binder_write_read bwr;
        size_t pos;

        memset(&bwr, 0, sizeof(bwr));
        bwr.write_size = 0;
        bwr.write_consumed = 0;
        bwr.write_buffer = 0;
        bwr.read_size = (binder_size_t)sizeof(g_read_buf);
        bwr.read_consumed = 0;
        bwr.read_buffer = (binder_uintptr_t)(uintptr_t)g_read_buf;

        if (ioctl(fd, BINDER_WRITE_READ, &bwr) < 0) {
            if (errno == EINTR) {
                if (g_stop) {
                    break;
                }
                continue;
            }
            fprintf(stderr, "MGR_A_ERR read errno=%d (%s)\n",
                    errno, strerror(errno));
            return -1;
        }

        pos = 0;
        while (pos < (size_t)bwr.read_consumed) {
            uint32_t cmd;

            if (pos + sizeof(cmd) > (size_t)bwr.read_consumed) {
                fprintf(stderr, "MGR_A_ERR malformed read buffer\n");
                return -1;
            }
            memcpy(&cmd, g_read_buf + pos, sizeof(cmd));
            pos += sizeof(cmd);

            if (cmd == (uint32_t)BR_NOOP ||
                cmd == (uint32_t)BR_TRANSACTION_COMPLETE) {
                continue;
            } else if (cmd == (uint32_t)BR_TRANSACTION) {
                struct binder_transaction_data tr;

                if (pos + sizeof(tr) > (size_t)bwr.read_consumed) {
                    fprintf(stderr, "MGR_A_ERR malformed transaction\n");
                    return -1;
                }
                memcpy(&tr, g_read_buf + pos, sizeof(tr));
                pos += sizeof(tr);
                if (a_handle_transaction(fd, &tr) != 0) {
                    return -1;
                }
            } else if (cmd == (uint32_t)A_BR_TRANSACTION_SEC_CTX) {
                struct a_binder_transaction_data_secctx trs;

                if (pos + sizeof(trs) > (size_t)bwr.read_consumed) {
                    fprintf(stderr, "MGR_A_ERR malformed secctx transaction\n");
                    return -1;
                }
                memcpy(&trs, g_read_buf + pos, sizeof(trs));
                pos += sizeof(trs);
                if (a_handle_transaction(fd, &trs.transaction_data) != 0) {
                    return -1;
                }
            } else if (cmd == (uint32_t)BR_FAILED_REPLY ||
                       cmd == (uint32_t)BR_DEAD_REPLY ||
                       cmd == (uint32_t)BR_SPAWN_LOOPER) {
                continue;
            } else if (cmd == (uint32_t)BR_INCREFS ||
                       cmd == (uint32_t)BR_ACQUIRE ||
                       cmd == (uint32_t)BR_RELEASE ||
                       cmd == (uint32_t)BR_DECREFS) {
                struct binder_ptr_cookie pc;

                if (pos + sizeof(pc) > (size_t)bwr.read_consumed) {
                    fprintf(stderr, "MGR_A_ERR malformed node ref\n");
                    return -1;
                }
                pos += sizeof(pc);
            } else if (cmd == (uint32_t)BR_DEAD_BINDER ||
                       cmd == (uint32_t)BR_CLEAR_DEATH_NOTIFICATION_DONE) {
                binder_uintptr_t cookie;

                if (pos + sizeof(cookie) > (size_t)bwr.read_consumed) {
                    fprintf(stderr, "MGR_A_ERR malformed death notification\n");
                    return -1;
                }
                pos += sizeof(cookie);
            } else {
                fprintf(stderr,
                        "MGR_A_ERR unexpected read cmd=0x%x pos=%zu consumed=%llu\n",
                        cmd, pos, (unsigned long long)bwr.read_consumed);
                return -1;
            }
        }
    }

    return 0;
}

int main(int argc, char **argv)
{
    const char *dev;
    int fd;
    int rc;
    char domain[256];
    struct sigaction sa;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <private-binder-device>\n", argv[0]);
        return 2;
    }

    dev = argv[1];
    fd = a_open_binder(dev);
    if (fd < 0) {
        return 1;
    }
    if (a_mmap_binder(fd) != 0) {
        return 1;
    }
    if (a_become_manager(fd) != 0) {
        return 1;
    }

    a_read_domain(domain, sizeof(domain));
    printf("MGR_A_READY device=%s\n", dev);
    printf("MGR_A_READY domain=%s\n", domain);
    fflush(stdout);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = a_on_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, NULL) != 0) {
        fprintf(stderr, "MGR_A_ERR sigaction errno=%d (%s)\n",
                errno, strerror(errno));
        return 1;
    }
    alarm(A_ALARM_SECONDS);

    rc = serve_forever(fd);
    alarm(0);
    return (rc == 0) ? 0 : 1;
}
