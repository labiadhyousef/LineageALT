#ifndef HL_BINDER_COMMON_H
#define HL_BINDER_COMMON_H

#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define HL_MAP_SIZE (1024u * 1024u)
#define HL_NAME_LEN 64
#define HL_MAX_SERVICES 8

#define HL_TXN_PING      0x484c0001u
#define HL_TXN_REG_ADD   0x484c0002u
#define HL_TXN_REG_FIND  0x484c0003u
#define HL_TXN_REG_CALL  0x484c0004u

#define HL_PING_REPLY    0x484c504fu
#define HL_CALL_MASK     0x484c5052u

#define HL_REG_OK        0u
#define HL_REG_NOT_FOUND 1u
#define HL_REG_FULL      2u
#define HL_REG_BAD       3u

struct hl_reg_name {
    char name[HL_NAME_LEN];
};

struct hl_reg_add {
    char name[HL_NAME_LEN];
    uint32_t token;
};

struct hl_reg_find_reply {
    uint32_t status;
    uint32_t token;
};

struct hl_reg_call_req {
    uint32_t token;
};

struct hl_reg_call_reply {
    uint32_t status;
    uint32_t result;
};

struct hl_binder {
    int fd;
    void *map;
};

static inline void hl_print_domain(const char *tag) {
    char buf[160];
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("%s domain=?\n", tag);
        return;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        printf("%s domain=?\n", tag);
        return;
    }
    buf[n] = '\0';
    buf[strcspn(buf, "\n")] = '\0';
    printf("%s domain=%s\n", tag, buf);
}

static inline int hl_open_binder(const char *path, struct hl_binder *out) {
    memset(out, 0, sizeof(*out));
    out->fd = -1;

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "open %s failed: %s\n", path, strerror(errno));
        return -1;
    }

    struct binder_version ver;
    memset(&ver, 0, sizeof(ver));
    if (ioctl(fd, BINDER_VERSION, &ver) != 0) {
        fprintf(stderr, "BINDER_VERSION failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    if (ver.protocol_version != BINDER_CURRENT_PROTOCOL_VERSION) {
        fprintf(stderr, "Binder protocol mismatch: kernel=%d user=%d\n",
                ver.protocol_version, BINDER_CURRENT_PROTOCOL_VERSION);
        close(fd);
        errno = EPROTO;
        return -1;
    }

    void *map = mmap(NULL, HL_MAP_SIZE, PROT_READ,
                     MAP_PRIVATE | MAP_NORESERVE, fd, 0);
    if (map == MAP_FAILED) {
        fprintf(stderr, "mmap %s failed: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }

    out->fd = fd;
    out->map = map;
    return 0;
}

static inline int hl_set_context_mgr_ext(int fd) {
    struct flat_binder_object fbo;
    memset(&fbo, 0, sizeof(fbo));
    fbo.flags = FLAT_BINDER_FLAG_TXN_SECURITY_CTX;
    return ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &fbo);
}

static inline int hl_write_cmd(int fd, const void *buf, size_t len) {
    struct binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = (binder_size_t)len;
    bwr.write_buffer = (binder_uintptr_t)(uintptr_t)buf;

    if (ioctl(fd, BINDER_WRITE_READ, &bwr) < 0) {
        return -1;
    }
    if (bwr.write_consumed != (binder_size_t)len) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static inline int hl_free_buffer(int fd, binder_uintptr_t ptr) {
    unsigned char wbuf[4 + sizeof(binder_uintptr_t)];
    uint32_t cmd = (uint32_t)BC_FREE_BUFFER;
    memcpy(wbuf, &cmd, 4);
    memcpy(wbuf + 4, &ptr, sizeof(ptr));
    return hl_write_cmd(fd, wbuf, sizeof(wbuf));
}

static inline int hl_enter_looper(int fd) {
    uint32_t cmd = (uint32_t)BC_ENTER_LOOPER;
    return hl_write_cmd(fd, &cmd, sizeof(cmd));
}

static inline int hl_send_transaction(int fd, uint32_t handle, uint32_t code,
                                      const void *data, size_t len) {
    struct binder_transaction_data tr;
    memset(&tr, 0, sizeof(tr));
    tr.target.handle = handle;
    tr.code = code;
    tr.flags = 0;
    tr.data_size = (binder_size_t)len;
    tr.offsets_size = 0;
    tr.data.ptr.buffer = (binder_uintptr_t)(uintptr_t)data;
    tr.data.ptr.offsets = 0;

    unsigned char wbuf[4 + sizeof(tr)];
    uint32_t cmd = (uint32_t)BC_TRANSACTION;
    memcpy(wbuf, &cmd, 4);
    memcpy(wbuf + 4, &tr, sizeof(tr));
    return hl_write_cmd(fd, wbuf, sizeof(wbuf));
}

static inline int hl_send_reply(int fd, uint32_t code,
                                const void *data, size_t len) {
    struct binder_transaction_data tr;
    memset(&tr, 0, sizeof(tr));
    tr.code = code;
    tr.flags = 0;
    tr.data_size = (binder_size_t)len;
    tr.offsets_size = 0;
    tr.data.ptr.buffer = (binder_uintptr_t)(uintptr_t)data;
    tr.data.ptr.offsets = 0;

    unsigned char wbuf[4 + sizeof(tr)];
    uint32_t cmd = (uint32_t)BC_REPLY;
    memcpy(wbuf, &cmd, 4);
    memcpy(wbuf + 4, &tr, sizeof(tr));
    return hl_write_cmd(fd, wbuf, sizeof(wbuf));
}

static inline int hl_binder_call(int fd, uint32_t handle, uint32_t code,
                                 const void *data, size_t data_len,
                                 void *reply, size_t *reply_len,
                                 uint32_t *reply_code) {
    if (hl_send_transaction(fd, handle, code, data, data_len) != 0) {
        return -1;
    }

    for (;;) {
        union {
            uint64_t align;
            unsigned char bytes[512];
        } rd;
        struct binder_write_read bwr;
        memset(&bwr, 0, sizeof(bwr));
        bwr.read_size = sizeof(rd.bytes);
        bwr.read_buffer = (binder_uintptr_t)(uintptr_t)rd.bytes;

        if (ioctl(fd, BINDER_WRITE_READ, &bwr) < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (bwr.read_consumed == 0) {
            continue;
        }

        size_t pos = 0;
        size_t consumed = (size_t)bwr.read_consumed;
        while (pos + 4 <= consumed) {
            uint32_t cmd;
            memcpy(&cmd, rd.bytes + pos, 4);
            pos += 4;

            switch (cmd) {
                case BR_NOOP:
                case BR_OK:
                case BR_SPAWN_LOOPER:
                case BR_FINISHED:
                case BR_TRANSACTION_COMPLETE:
                case BR_ONEWAY_SPAM_SUSPECT:
                case BR_TRANSACTION_PENDING_FROZEN:
                    break;

                case BR_REPLY: {
                    if (pos + sizeof(struct binder_transaction_data) > consumed) {
                        errno = EPROTO;
                        return -1;
                    }
                    struct binder_transaction_data tr;
                    memcpy(&tr, rd.bytes + pos, sizeof(tr));
                    pos += sizeof(tr);

                    int rc = 0;
                    if (tr.data_size > (binder_size_t)*reply_len) {
                        errno = EMSGSIZE;
                        rc = -1;
                    } else if (tr.data_size > 0) {
                        if (reply == NULL || tr.data.ptr.buffer == 0) {
                            errno = EFAULT;
                            rc = -1;
                        } else {
                            memcpy(reply,
                                   (const void *)(uintptr_t)tr.data.ptr.buffer,
                                   (size_t)tr.data_size);
                        }
                    }

                    if (tr.data.ptr.buffer != 0) {
                        if (hl_free_buffer(fd, tr.data.ptr.buffer) != 0) {
                            rc = -1;
                        }
                    }
                    if (rc == 0) {
                        *reply_len = (size_t)tr.data_size;
                        if (reply_code != NULL) {
                            *reply_code = tr.code;
                        }
                    }
                    return rc;
                }

                case BR_ERROR: {
                    if (pos + 4 > consumed) {
                        errno = EPROTO;
                        return -1;
                    }
                    int32_t err;
                    memcpy(&err, rd.bytes + pos, 4);
                    pos += 4;
                    errno = err < 0 ? -err : err;
                    return -1;
                }

                case BR_DEAD_REPLY:
                    errno = EHOSTDOWN;
                    return -1;

                case BR_FAILED_REPLY:
                    errno = EPERM;
                    return -1;

                case BR_INCREFS:
                case BR_ACQUIRE:
                case BR_RELEASE:
                case BR_DECREFS:
                    if (pos + sizeof(struct binder_ptr_cookie) > consumed) {
                        errno = EPROTO;
                        return -1;
                    }
                    pos += sizeof(struct binder_ptr_cookie);
                    break;

                case BR_DEAD_BINDER:
                case BR_CLEAR_DEATH_NOTIFICATION_DONE:
                    if (pos + sizeof(binder_uintptr_t) > consumed) {
                        errno = EPROTO;
                        return -1;
                    }
                    pos += sizeof(binder_uintptr_t);
                    break;

                default:
                    fprintf(stderr, "client: unknown BR command 0x%x\n", cmd);
                    errno = EPROTO;
                    return -1;
            }
        }
    }
}

#endif
