/*
 * tool_run.h — test helper: one hem-tool core command run against the SDK's
 * fake transport (the login pair of fixtures/ejwt_login_vector.h, then the
 * scripted device replies), its stdout / stderr captured and the requests
 * it sent readable. Header-only (static inline) for the verify / ecdh / mac
 * unit tests; include after cmocka.h, ehem headers, proto_auth.h, ejwt.h,
 * transport.h, fake_transport.h and fixtures/ejwt_login_vector.h.
 */
#ifndef HEM_TEST_TOOL_RUN_H
#define HEM_TEST_TOOL_RUN_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TR_CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"

/* One scripted device reply: an HTTP status and its body. */
typedef struct {
    long        status;
    const char *body;
} tr_reply;

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err, *in;
    char           *out_text;    /* stdout, NUL-terminated */
    size_t          out_len;
    char           *err_text;
    size_t          requests;    /* every request sent, the login included */
} tr_run;

static int64_t tr_now;
static inline int64_t tr_now_fn(void) { return tr_now; }

static inline void tr_push(ehem_transport *f, long status, const char *body)
{
    assert_int_equal(fake_transport_push_response(f, EHEM_OK, status, body),
                     0);
}

static inline void tr_push_login(ehem_transport *f)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    tr_push(f, 200, TR_CHALLENGE_JSON);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"st\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                            sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    tr_push(f, 200, resp);
}

static inline char *tr_slurp(FILE *f, size_t *n)
{
    long len;
    char *b;
    fflush(f);
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    rewind(f);
    b = malloc((size_t)len + 1);
    assert_non_null(b);
    assert_int_equal(fread(b, 1, (size_t)len, f), (size_t)len);
    b[len] = '\0';
    if (n != NULL) {
        *n = (size_t)len;
    }
    return b;
}

/* Set up a run: `login` scripts the login pair first, then the `n` replies;
 * `in` / `in_len` become the command's stdin (NULL = an empty one). */
static inline void tr_begin(tr_run *r, int login, const tr_reply *replies,
                            size_t n, const void *in, size_t in_len)
{
    ehem_options opts;
    size_t i;
    memset(r, 0, sizeof *r);
    tr_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(tr_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    r->fake = fake_transport_new();
    assert_non_null(r->fake);
    ehem_options_init(&opts);
    opts.transport = r->fake;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &r->ctx),
                     EHEM_OK);
    if (login) {
        tr_push_login(r->fake);
    }
    for (i = 0; i < n; i++) {
        tr_push(r->fake, replies[i].status, replies[i].body);
    }
    r->out = tmpfile();
    r->err = tmpfile();
    r->in = tmpfile();
    assert_non_null(r->out);
    assert_non_null(r->err);
    assert_non_null(r->in);
    if (in != NULL && in_len > 0) {
        assert_int_equal(fwrite(in, 1, in_len, r->in), in_len);
    }
    rewind(r->in);
}

/* After the command: capture stdout / stderr and the request count. */
static inline void tr_end(tr_run *r)
{
    r->out_text = tr_slurp(r->out, &r->out_len);
    r->err_text = tr_slurp(r->err, NULL);
    r->requests = fake_transport_request_count(r->fake);
}

static inline const char *tr_path(const tr_run *r, size_t i)
{
    const fake_captured_request *q = fake_transport_request(r->fake, i);
    assert_non_null(q);
    return q->path;
}

/* Request i's body as text ("" for none). */
static inline const char *tr_body(const tr_run *r, size_t i)
{
    const fake_captured_request *q = fake_transport_request(r->fake, i);
    assert_non_null(q);
    return q->body != NULL ? (const char *)q->body : "";
}

static inline void tr_done(tr_run *r)
{
    free(r->out_text);
    free(r->err_text);
    fclose(r->out);
    fclose(r->err);
    fclose(r->in);
    ehem_ctx_destroy(r->ctx);
    fake_transport_free(r->fake);
}

/* Fail with both texts when `needle` is not in `hay`. */
static inline void tr_expect_in(const char *hay, const char *needle)
{
    if (strstr(hay, needle) == NULL) {
        fail_msg("'%s' lacks '%s'", hay, needle);
    }
}

#endif /* HEM_TEST_TOOL_RUN_H */
