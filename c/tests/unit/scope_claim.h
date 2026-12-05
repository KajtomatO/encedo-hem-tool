/*
 * scope_claim.h — test helper: the eJWT `scope` claim a login POST carried
 * (the SDK's tests/unit/test_auth.c post_scope_claim, header-only for the
 * hem-tool unit tests that check REQ-TOOL-033's one login per command).
 * Include after cmocka.h, ejwt.h and fake_transport.h.
 */
#ifndef HEM_TEST_SCOPE_CLAIM_H
#define HEM_TEST_SCOPE_CLAIM_H

#include <string.h>

/* The JSON text of the `scope` claim of request `i` (a POST to
 * /api/auth/token): "\"a\"" for one value, "[\"a\",\"b\"]" for a set. */
static void scope_claim_of(ehem_transport *fake, size_t i, char *out,
                           size_t cap)
{
    const fake_captured_request *r = fake_transport_request(fake, i);
    const char *q, *d1, *d2, *s;
    uint8_t raw[1024];
    char payload[1024];
    size_t len, n;

    assert_non_null(r);
    assert_int_equal(r->method, EHEM_HTTP_POST);
    assert_string_equal(r->path, "/api/auth/token");
    assert_memory_equal(r->body, "{\"auth\":\"", 9);
    q = (const char *)r->body + 9;
    d1 = strchr(q, '.');
    assert_non_null(d1);
    d2 = strchr(d1 + 1, '.');
    assert_non_null(d2);
    n = ehem_b64url_decode(d1 + 1, (size_t)(d2 - (d1 + 1)), raw, sizeof raw);
    assert_int_not_equal(n, (size_t)-1);
    assert_true(n < sizeof payload);
    memcpy(payload, raw, n);
    payload[n] = '\0';
    s = strstr(payload, "\"scope\":");
    assert_non_null(s);
    s += 8;
    len = strlen(s);
    assert_true(len >= 2 && s[len - 1] == '}');
    len--;
    assert_true(len < cap);
    memcpy(out, s, len);
    out[len] = '\0';
}

/* The number of login POSTs (token requests) among the captured requests. */
static size_t count_token_posts(ehem_transport *fake)
{
    size_t i, n = 0, total = fake_transport_request_count(fake);
    for (i = 0; i < total; i++) {
        const fake_captured_request *r = fake_transport_request(fake, i);
        if (r != NULL && r->method == EHEM_HTTP_POST &&
            strcmp(r->path, "/api/auth/token") == 0) {
            n++;
        }
    }
    return n;
}

#endif /* HEM_TEST_SCOPE_CLAIM_H */
