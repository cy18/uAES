/* Host-only fixture reader for check_wycheproof.py. */
#include "uaes.h"
#include "test_key.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    size_t len;
    uint8_t data[1024];
} Field;

typedef struct {
    bool valid;
    Field key, iv, aad, msg, ct, tag;
} Case;

static unsigned ReadU16(FILE *file)
{
    int hi = fgetc(file);
    int lo = fgetc(file);
    if (hi == EOF || lo == EOF) {
        fprintf(stderr, "Truncated fixture\n");
        exit(2);
    }
    return (unsigned)hi * 256u + (unsigned)lo;
}

static void ReadField(FILE *file, Field *field)
{
    field->len = ReadU16(file);
    if (field->len > sizeof(field->data)
        || fread(field->data, 1, field->len, file) != field->len) {
        fprintf(stderr, "Invalid fixture field\n");
        exit(2);
    }
}

/* Make a missing write visible even for all-zero answers or repeated cases. */
static void Prefill(uint8_t *out, const Field *expected)
{
    for (size_t i = 0; i < expected->len; ++i) {
        out[i] = (uint8_t)~expected->data[i];
    }
}

static bool CheckAead(const Case *v, bool ccm)
{
    uint8_t out[sizeof(v->msg.data)], tag[16];
    UAES_AES_Ctx_t aes;
    if (!InitTestKey(&aes, v->key.data, v->key.len)
        || v->tag.len > sizeof(tag)
        || (ccm && v->iv.len > UINT8_MAX)) {
        return false;
    }
    if (v->valid) {
        Prefill(out, &v->ct);
        Prefill(tag, &v->tag);
        bool encrypted;
        if (ccm) {
            encrypted = UAES_CCM_SimpleEncrypt(&aes, v->iv.data,
                (uint8_t)v->iv.len, v->aad.data, v->aad.len, v->msg.data,
                out, v->msg.len, tag, (uint8_t)v->tag.len);
        } else {
            encrypted = UAES_GCM_SimpleEncrypt(&aes, v->iv.data,
                v->iv.len, v->aad.data, v->aad.len, v->msg.data,
                out, v->msg.len, tag, v->tag.len);
        }
        if (!encrypted || v->msg.len != v->ct.len || memcmp(out, v->ct.data, v->ct.len)
            || memcmp(tag, v->tag.data, v->tag.len)) {
            return false;
        }
    }
    /* Decrypt the published answer independently of the encryption output. */
    Prefill(out, &v->msg);
    bool ok;
    if (ccm) {
        ok = UAES_CCM_SimpleDecrypt(&aes, v->iv.data,
            (uint8_t)v->iv.len, v->aad.data, v->aad.len, v->ct.data, out,
            v->ct.len, v->tag.data, (uint8_t)v->tag.len);
    } else {
        ok = UAES_GCM_SimpleDecrypt(&aes, v->iv.data,
            v->iv.len, v->aad.data, v->aad.len, v->ct.data, out,
            v->ct.len, v->tag.data, v->tag.len);
    }
    return ok == v->valid && (!ok || !memcmp(out, v->msg.data, v->msg.len));
}

static bool Check(const char *suite, const Case *v)
{
    if (!strcmp(suite, "aes_ccm")) {
        return CheckAead(v, true);
    }
    if (!strcmp(suite, "aes_gcm") || !strcmp(suite, "aes_gmac")) {
        return CheckAead(v, false);
    }
    fprintf(stderr, "Unknown suite %s\n", suite);
    exit(2);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        return 2;
    }
    unsigned count = (unsigned)strtoul(argv[3], NULL, 10);
    FILE *file = fopen(argv[2], "rb");
    if (!file || !count) {
        return 2;
    }
    unsigned failed = 0;
    for (unsigned i = 0; i < count; ++i) {
        Case v;
        unsigned id = ReadU16(file);
        int valid = fgetc(file);
        if (valid != 0 && valid != 1) {
            return 2;
        }
        v.valid = valid != 0;
        ReadField(file, &v.key);
        ReadField(file, &v.iv);
        ReadField(file, &v.aad);
        ReadField(file, &v.msg);
        ReadField(file, &v.ct);
        ReadField(file, &v.tag);
        if (!Check(argv[1], &v)) {
            fprintf(stderr, "%s tcId=%u expected %s\n", argv[1], id,
                    v.valid ? "success" : "rejection");
            ++failed;
        }
    }
    if (fgetc(file) != EOF || ferror(file)) {
        fprintf(stderr, "Unexpected trailing data or read error\n");
        return 2;
    }
    fclose(file);
    printf("%s passed=%u failed=%u\n", argv[1], count - failed, failed);
    return failed != 0;
}
