#include "hl_binder_common.h"

#define C_TXN_ADD 1u
#define C_TXN_FIND 2u
#define C_TXN_CALL 3u
#define C_ADD_TOKEN 0x12345678u

static uint32_t parse_u32(const char *s) {
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v > 0xffffffffUL) {
        fprintf(stderr, "bad uint32: %s\n", s);
        exit(2);
    }
    return (uint32_t)v;
}

static int do_call(struct hl_binder *b, uint32_t code,
                   const void *req, size_t req_len,
                   void *resp, size_t resp_len) {
    size_t got = resp_len;
    uint32_t reply_code = 0;
    int rc = hl_binder_call(b->fd, 0, code, req, req_len,
                            resp, &got, &reply_code);
    if (rc != 0) {
        fprintf(stderr, "binder call code=0x%x failed: %s\n",
                code, strerror(errno));
        return -1;
    }
    if (got != resp_len || reply_code != code) {
        fprintf(stderr, "binder reply size/code mismatch: got=%zu want=%zu "
                        "reply_code=0x%x want=0x%x\n",
                got, resp_len, reply_code, code);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 3) {
        fprintf(stderr,
                "usage: %s <device> add <name> <token> | "
                "find <name> | call <token>\n", argv[0]);
        return 2;
    }

    const char *cmd = argv[2];
    struct hl_binder b;
    if (hl_open_binder(argv[1], &b) != 0) {
        return 1;
    }

    if (strcmp(cmd, "add") == 0 && argc == 5) {
        struct hl_reg_add req;
        memset(&req, 0, sizeof(req));
        snprintf(req.name, sizeof(req.name), "%s", argv[3]);
        req.token = parse_u32(argv[4]);

        uint32_t resp = 0;
        if (do_call(&b, C_TXN_ADD, &req, sizeof(req),
                    &resp, sizeof(resp)) != 0) {
            return 1;
        }
        if (resp != C_ADD_TOKEN) {
            printf("FAIL add name=%s token=0x%08x expected=0x%08x\n",
                   req.name, resp, C_ADD_TOKEN);
            return 1;
        }
        printf("PASS add name=%s token=0x%08x\n", req.name, resp);
        return 0;
    }

    if (strcmp(cmd, "find") == 0 && argc == 4) {
        struct hl_reg_name req;
        memset(&req, 0, sizeof(req));
        snprintf(req.name, sizeof(req.name), "%s", argv[3]);

        uint32_t resp = 0;
        if (do_call(&b, C_TXN_FIND, &req, sizeof(req),
                    &resp, sizeof(resp)) != 0) {
            return 1;
        }
        if (resp == 0) {
            printf("NOT_FOUND name=%s\n", req.name);
            return 0;
        }
        printf("PASS find name=%s token=0x%08x\n", req.name, resp);
        return 0;
    }

    if (strcmp(cmd, "call") == 0 && argc == 4) {
        struct hl_reg_call_req req;
        memset(&req, 0, sizeof(req));
        req.token = parse_u32(argv[3]);

        uint32_t resp = 0;
        if (do_call(&b, C_TXN_CALL, &req, sizeof(req),
                    &resp, sizeof(resp)) != 0) {
            return 1;
        }
        uint32_t expected = req.token ^ HL_CALL_MASK;
        if (resp != expected) {
            printf("FAIL call token=0x%08x result=0x%08x expected=0x%08x\n",
                   req.token, resp, expected);
            return 1;
        }
        printf("PASS call token=0x%08x result=0x%08x\n",
               req.token, resp);
        return 0;
    }

    fprintf(stderr, "bad arguments\n");
    return 2;
}
