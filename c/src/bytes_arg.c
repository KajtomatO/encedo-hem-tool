/*
 * bytes_arg.c — byte-string option values (see bytes_arg.h).
 *
 * implements: REQ-TOOL-040
 */
#include "bytes_arg.h"

#include <string.h>

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int b64val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static hem_bytes_rc decode_hex(const char *s, uint8_t *buf, size_t cap,
                               size_t *len, const char **why)
{
    size_t n = strlen(s), i;

    if (n % 2 != 0) {
        *why = "hex: needs an even number of hex digits";
        return HEM_BYTES_BAD;
    }
    for (i = 0; i < n; i++) {
        if (hexval(s[i]) < 0) {
            *why = "hex: takes hex digits only (no blanks or separators)";
            return HEM_BYTES_BAD;
        }
    }
    if (n / 2 > cap) {
        *why = "the value is longer than this option allows";
        return HEM_BYTES_TOO_LONG;
    }
    for (i = 0; i < n / 2; i++) {
        buf[i] = (uint8_t)((hexval(s[2 * i]) << 4) | hexval(s[2 * i + 1]));
    }
    *len = n / 2;
    return HEM_BYTES_OK;
}

/* Standard, padded base64: groups of four, '=' only in the last group (one
 * or two), no blanks. */
static hem_bytes_rc decode_b64_n(const char *s, size_t n, uint8_t *buf,
                                 size_t cap, size_t *len, const char **why)
{
    size_t i, out = 0, pad = 0;

    if (n % 4 != 0) {
        *why = "b64: takes padded standard base64 (a multiple of 4 characters)";
        return HEM_BYTES_BAD;
    }
    if (n >= 1 && s[n - 1] == '=') pad++;
    if (n >= 2 && s[n - 2] == '=') pad++;
    for (i = 0; i < n - pad; i++) {
        if (b64val(s[i]) < 0) {
            *why = "b64: takes the standard base64 alphabet only (no blanks)";
            return HEM_BYTES_BAD;
        }
    }
    if (n / 4 * 3 - pad > cap) {
        *why = "the value is longer than this option allows";
        return HEM_BYTES_TOO_LONG;
    }
    for (i = 0; i < n; i += 4) {
        int a = b64val(s[i]), b = b64val(s[i + 1]);
        int c = (s[i + 2] == '=') ? 0 : b64val(s[i + 2]);
        int d = (s[i + 3] == '=') ? 0 : b64val(s[i + 3]);
        unsigned long v = ((unsigned long)a << 18) | ((unsigned long)b << 12) |
                          ((unsigned long)c << 6) | (unsigned long)d;
        buf[out++] = (uint8_t)(v >> 16);
        if (s[i + 2] != '=') {
            buf[out++] = (uint8_t)(v >> 8);
        }
        if (s[i + 3] != '=') {
            buf[out++] = (uint8_t)v;
        }
    }
    *len = out;
    return HEM_BYTES_OK;
}

static hem_bytes_rc decode_b64(const char *s, uint8_t *buf, size_t cap,
                               size_t *len, const char **why)
{
    return decode_b64_n(s, strlen(s), buf, cap, len, why);
}

int hem_b64_decode_strict(const char *s, size_t n, uint8_t *buf, size_t cap,
                          size_t *len)
{
    const char *why = NULL;
    *len = 0;
    if (s == NULL) {
        return -1;
    }
    return decode_b64_n(s, n, buf, cap, len, &why) == HEM_BYTES_OK ? 0 : -1;
}

static hem_bytes_rc read_file(const char *path, uint8_t *buf, size_t cap,
                              size_t *len, const char **why)
{
    FILE *f;
    size_t got = 0;
    int c;

    if (path[0] == '\0') {
        *why = "file: needs a path";
        return HEM_BYTES_BAD;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        *why = "file: cannot open the file";
        return HEM_BYTES_UNREADABLE;
    }
    if (cap > 0) {
        got = fread(buf, 1, cap, f);
    }
    if (ferror(f)) {
        fclose(f);
        *why = "file: cannot read the file";
        return HEM_BYTES_UNREADABLE;
    }
    /* One byte past the cap tells "too long" - read no further. */
    c = fgetc(f);
    fclose(f);
    if (c != EOF) {
        *why = "the value is longer than this option allows";
        return HEM_BYTES_TOO_LONG;
    }
    *len = got;
    return HEM_BYTES_OK;
}

hem_bytes_rc hem_bytes_arg(const char *arg, uint8_t *buf, size_t cap,
                           size_t *len, const char **why_out)
{
    const char *why_local = NULL;
    const char **why = (why_out != NULL) ? why_out : &why_local;
    size_t n;

    *len = 0;
    *why = NULL;
    if (arg == NULL || arg[0] == '\0') {
        return HEM_BYTES_OK;                       /* absent */
    }
    if (strncmp(arg, "hex:", 4) == 0) {
        return decode_hex(arg + 4, buf, cap, len, why);
    }
    if (strncmp(arg, "b64:", 4) == 0) {
        return decode_b64(arg + 4, buf, cap, len, why);
    }
    if (strncmp(arg, "file:", 5) == 0) {
        return read_file(arg + 5, buf, cap, len, why);
    }
    if (strncmp(arg, "text:", 5) == 0) {
        n = strlen(arg + 5);
        if (n > cap) {
            *why = "the value is longer than this option allows";
            return HEM_BYTES_TOO_LONG;
        }
        memcpy(buf, arg + 5, n);
        *len = n;
        return HEM_BYTES_OK;
    }
    *why = "no hex:, b64:, file: or text: prefix";
    return HEM_BYTES_BAD;
}

int hem_bytes_option(const char *opt, const char *arg, uint8_t *buf,
                     size_t cap, size_t *len, FILE *err)
{
    const char *why = NULL;
    hem_bytes_rc rc = hem_bytes_arg(arg, buf, cap, len, &why);

    if (err == NULL) {
        err = stderr;
    }
    switch (rc) {
    case HEM_BYTES_OK:
        return 0;
    case HEM_BYTES_TOO_LONG:
        fprintf(err, "error: %s: longer than %lu bytes\n", opt,
                (unsigned long)cap);
        return 2;
    case HEM_BYTES_BAD:
        if (strncmp(arg, "hex:", 4) != 0 && strncmp(arg, "b64:", 4) != 0 &&
            strncmp(arg, "file:", 5) != 0) {
            fprintf(err, "error: %s: %s - use text:%s for a literal "
                         "(see hem-tool help)\n", opt, why, arg);
            return 2;
        }
        /* fall through */
    default:
        fprintf(err, "error: %s: %s\n", opt, why != NULL ? why : "invalid value");
        return 2;
    }
}

void hem_bytes_help(FILE *f)
{
    fprintf(f,
            "\nBYTES values: hex:H (hex digits), b64:B (padded base64),\n"
            "file:PATH (the file's bytes) or text:T (T as given); a value\n"
            "without one of these prefixes is refused, an empty one is absent.\n");
}
