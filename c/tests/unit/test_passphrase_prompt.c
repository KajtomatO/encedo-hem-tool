/*
 * test_passphrase_prompt.c - the hidden passphrase prompt (hem-tool 2.0.0,
 * the replacement of the removed --passphrase), driven through its terminal
 * hook and the SDK's fake transport.
 *
 * verifies: REQ-TOOL-067 (EHEM_PASSPHRASE unset: the passphrase is asked on
 *           the terminal hook - never on the command's stdout - and the
 *           command logs in with it [the token request equals the one of the
 *           same passphrase given directly]; stdin data reaches `sign`
 *           unchanged; asked once per run; no answer -> exit 2 with zero
 *           requests; a usage error asks nothing; the prompt off -> no
 *           question),
 *           REQ-TOOL-067 rev 2 (an empty answer is sent: the login's token
 *           request equals the one of "" given directly, and differs from
 *           another passphrase's; asked twice (init-device) an empty answer
 *           is still exit 2 with nothing kept),
 *           REQ-TOOL-018 rev 6 (--mobile asks no passphrase),
 *           REQ-TOOL-020 rev 6 (a passphrase from the environment asks
 *           nothing)
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "ehem/ehem.h"
#include "ehem/auth.h"
#include "proto_auth.h"
#include "ejwt.h"
#include "transport.h"
#include "fake_transport.h"
#include "fixtures/ejwt_login_vector.h"

#include "random.h"
#include "sign.h"
#include "tool_auth.h"

#define CHALLENGE_JSON \
    "{\"eid\":\"" EJWT_FX_EID "\",\"spk\":\"" EJWT_FX_SPK "\"," \
    "\"jti\":\"" EJWT_FX_JTI "\",\"exp\":2000000000,\"lbl\":\"alice\"}"
#define TEST_KID "09bd0958e1499ecfd51ea62a3f49a84c"
#define ED_SIG_B64 "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hp" \
                   "amtsbW5vcHFyc3R1dnd4eXp7fH1+fw=="

static int64_t g_now;
static int64_t test_now_fn(void) { return g_now; }

/* The scripted terminal: answers in `in`, questions collected in `out`. */
typedef struct {
    FILE *in;
    FILE *out;
} term_t;

static void term_open(term_t *t, const char *answers)
{
    t->in = tmpfile();
    t->out = tmpfile();
    assert_non_null(t->in);
    assert_non_null(t->out);
    fputs(answers, t->in);
    rewind(t->in);
    hem_tool_set_prompt_terminal(t->in, t->out);
}

static void term_close(term_t *t)
{
    hem_tool_set_prompt_terminal(NULL, NULL);
    fclose(t->in);
    fclose(t->out);
}

/* Everything written to `f` so far (static buffer per slot). */
static const char *text_of(FILE *f, int slot)
{
    static char buf[4][4096];
    size_t n;
    fflush(f);
    rewind(f);
    n = fread(buf[slot], 1, sizeof buf[slot] - 1, f);
    buf[slot][n] = '\0';
    return buf[slot];
}

typedef struct {
    ehem_transport *fake;
    ehem_ctx       *ctx;
    FILE           *out, *err;
} env_t;

static void env_open(env_t *e)
{
    ehem_options opts;
    g_now = EJWT_FX_NOW;
    ehem_auth_test_set_clock(test_now_fn);
    ehem_auth_test_set_kdf_iters(1000);
    e->fake = fake_transport_new();
    assert_non_null(e->fake);
    ehem_options_init(&opts);
    opts.transport = e->fake;
    opts.confirm_timeout_ms = 2000;
    e->ctx = NULL;
    assert_int_equal(ehem_ctx_create("https://hem.local", &opts, &e->ctx),
                     EHEM_OK);
    e->out = tmpfile();
    e->err = tmpfile();
    assert_non_null(e->out);
    assert_non_null(e->err);
}

static void env_close(env_t *e)
{
    fclose(e->out);
    fclose(e->err);
    ehem_ctx_destroy(e->ctx);
    fake_transport_free(e->fake);
}

static void push(env_t *e, const char *body)
{
    assert_int_equal(fake_transport_push_response(e->fake, EHEM_OK, 200,
                                                  body), 0);
}

static void push_login(env_t *e)
{
    char payload[96], seg[160], resp[768];
    int m;
    size_t sn;
    push(e, CHALLENGE_JSON);
    m = snprintf(payload, sizeof payload, "{\"exp\":%lld,\"k\":\"pp\"}",
                 (long long)(EJWT_FX_NOW + 100000));
    sn = ehem_b64url_encode((const uint8_t *)payload, (size_t)m, seg,
                            sizeof seg);
    assert_int_not_equal(sn, (size_t)-1);
    snprintf(resp, sizeof resp, "{\"token\":\"hdr.%s.sig\"}", seg);
    push(e, resp);
}

static size_t requests(env_t *e)
{
    return fake_transport_request_count(e->fake);
}

/* The body of the token request (index 1 after the challenge). */
static const char *token_body(env_t *e, int slot)
{
    static char buf[2][2048];
    const fake_captured_request *r = fake_transport_request(e->fake, 1);
    assert_non_null(r);
    assert_string_equal(r->path, "/api/auth/token");
    snprintf(buf[slot], sizeof buf[slot], "%s", (const char *)r->body);
    return buf[slot];
}

/* `random 4` with `passphrase` (NULL = the environment unset); returns the
 * exit code. */
static int run_random(env_t *e, const char *passphrase, const char *count,
                      bool mobile)
{
    hem_random_opts o;
    memset(&o, 0, sizeof o);
    o.passphrase = passphrase;
    o.count_arg = count;
    o.mobile = mobile;
    o.check_firmware = false;
    o.out = e->out;
    o.err = e->err;
    return hem_random_run(e->ctx, &o);
}

/* --- the helper itself ----------------------------------------------------- */

static void test_ask_rules(void **state)
{
    term_t t;
    const char *pw;
    (void)state;

    /* Off (no terminal hook): no question, the caller's refusal follows. */
    hem_tool_set_prompt_terminal(NULL, NULL);
    pw = NULL;
    assert_int_equal(hem_tool_ask_passphrase(&pw, false, false, true, NULL), 0);
    assert_null(pw);
    assert_int_equal((int)hem_tool_prompt_count(), 0);

    /* One question on the terminal; the answer is kept for the run. */
    term_open(&t, "first\nsecond\n");
    pw = NULL;
    assert_int_equal(hem_tool_ask_passphrase(&pw, false, false, true, NULL), 0);
    assert_non_null(pw);
    assert_string_equal(pw, "first");
    assert_string_equal(text_of(t.out, 0), "passphrase: \n");
    pw = NULL;
    assert_int_equal(hem_tool_ask_passphrase(&pw, false, false, true, NULL), 0);
    assert_string_equal(pw, "first");                 /* not asked again */
    assert_int_equal((int)hem_tool_prompt_count(), 1);
    term_close(&t);

    /* --mobile, or a passphrase from the environment: no question. */
    term_open(&t, "x\n");
    pw = NULL;
    assert_int_equal(hem_tool_ask_passphrase(&pw, true, false, true, NULL), 0);
    assert_null(pw);
    pw = "from-env";
    assert_int_equal(hem_tool_ask_passphrase(&pw, false, true, true, NULL), 0);
    assert_string_equal(pw, "from-env");
    assert_int_equal((int)hem_tool_prompt_count(), 0);
    assert_string_equal(text_of(t.out, 0), "");
    term_close(&t);

    /* REQ-TOOL-067 rev 2: an empty answer is an answer - kept for the run
     * like any other. */
    term_open(&t, "\nsecond\n");
    pw = NULL;
    assert_int_equal(hem_tool_ask_passphrase(&pw, false, false, true, NULL), 0);
    assert_non_null(pw);
    assert_string_equal(pw, "");
    pw = NULL;
    assert_int_equal(hem_tool_ask_passphrase(&pw, false, false, true, NULL), 0);
    assert_string_equal(pw, "");                      /* not asked again */
    assert_int_equal((int)hem_tool_prompt_count(), 1);
    term_close(&t);

    /* Asked twice (a NEW device passphrase), an empty answer and the end of
     * input: exit 2, nothing kept. */
    {
        FILE *err = tmpfile();
        assert_non_null(err);
        term_open(&t, "\n\n");
        pw = NULL;
        assert_int_equal(hem_tool_ask_passphrase(&pw, false, true, false, err),
                         2);
        assert_null(pw);
        assert_int_equal((int)hem_tool_prompt_count(), 1);
        term_close(&t);
        term_open(&t, "");
        assert_int_equal(hem_tool_ask_passphrase(&pw, false, false, true, err),
                         2);
        assert_null(pw);
        term_close(&t);
        /* Twice: two different answers. */
        term_open(&t, "Kx7one\nKx7two\n");
        assert_int_equal(hem_tool_ask_passphrase(&pw, false, true, false, err),
                         2);
        assert_null(pw);
        assert_string_equal(text_of(t.out, 0),
                            "passphrase: \npassphrase (again): \n");
        term_close(&t);
        assert_non_null(strstr(text_of(err, 1),
                               "error: no passphrase - the answer was empty "
                               "(the device's new passphrase cannot be "
                               "empty)"));
        assert_non_null(strstr(text_of(err, 1),
                               "error: no passphrase - the input ended"));
        assert_non_null(strstr(text_of(err, 1),
                               "error: the two passphrases differ"));
        assert_null(strstr(text_of(err, 1), "Kx7"));
        fclose(err);
    }
}

/* --- a command ------------------------------------------------------------- */

/* The prompted passphrase is the one the login uses: the token request of a
 * prompted run equals the one of the same passphrase given directly, and
 * differs for another answer. The question never reaches the command's
 * stdout. */
static void test_command_logs_in_with_answer(void **state)
{
    env_t e;
    term_t t;
    char direct[2048];
    char direct_empty[2048];
    (void)state;

    hem_tool_set_prompt_terminal(NULL, NULL);
    env_open(&e);
    push_login(&e);
    push(&e, "{\"rnd\":\"AQIDBA==\"}");
    assert_int_equal(run_random(&e, EJWT_FX_PASSPHRASE, "4", false),
                     HEM_RANDOM_OK);
    snprintf(direct, sizeof direct, "%s", token_body(&e, 0));
    env_close(&e);

    env_open(&e);
    term_open(&t, EJWT_FX_PASSPHRASE "\n");
    push_login(&e);
    push(&e, "{\"rnd\":\"AQIDBA==\"}");
    assert_int_equal(run_random(&e, NULL, "4", false), HEM_RANDOM_OK);
    assert_string_equal(token_body(&e, 0), direct);
    assert_string_equal(text_of(e.out, 0), "01020304\n");
    assert_string_equal(text_of(t.out, 1), "passphrase: \n");
    assert_int_equal((int)hem_tool_prompt_count(), 1);
    term_close(&t);
    env_close(&e);

    env_open(&e);
    term_open(&t, "Kx7another\n");
    push_login(&e);
    push(&e, "{\"rnd\":\"AQIDBA==\"}");
    assert_int_equal(run_random(&e, NULL, "4", false), HEM_RANDOM_OK);
    assert_string_not_equal(token_body(&e, 0), direct);
    assert_null(strstr(text_of(e.err, 0), "Kx7"));
    term_close(&t);
    env_close(&e);
    /* REQ-TOOL-067 rev 2: an empty answer is sent - the token request is
     * the one of "" given directly (the prompt off), not another's. */
    hem_tool_set_prompt_terminal(NULL, NULL);
    env_open(&e);
    push_login(&e);
    push(&e, "{\"rnd\":\"AQIDBA==\"}");
    assert_int_equal(run_random(&e, "", "4", false), HEM_RANDOM_OK);
    snprintf(direct_empty, sizeof direct_empty, "%s", token_body(&e, 0));
    assert_string_not_equal(direct_empty, direct);
    env_close(&e);

    env_open(&e);
    term_open(&t, "\n");
    push_login(&e);
    push(&e, "{\"rnd\":\"AQIDBA==\"}");
    assert_int_equal(run_random(&e, NULL, "4", false), HEM_RANDOM_OK);
    assert_string_equal(token_body(&e, 0), direct_empty);
    assert_int_equal((int)requests(&e), 3);
    assert_string_equal(text_of(e.out, 0), "01020304\n");
    term_close(&t);
    env_close(&e);
}

/* No answer: exit 2 with zero requests. A usage error asks nothing.
 * --mobile asks nothing. (An empty answer is sent: REQ-TOOL-067 rev 2, in
 * test_command_logs_in_with_answer.) */
static void test_command_refusals(void **state)
{
    env_t e;
    term_t t;
    (void)state;

    env_open(&e);
    term_open(&t, "");
    assert_int_equal(run_random(&e, NULL, "4", false), HEM_RANDOM_USAGE);
    assert_int_equal((int)requests(&e), 0);
    term_close(&t);
    env_close(&e);

    env_open(&e);
    term_open(&t, "pw\n");
    assert_int_equal(run_random(&e, NULL, "0", false), HEM_RANDOM_USAGE);
    assert_int_equal((int)requests(&e), 0);
    assert_int_equal((int)hem_tool_prompt_count(), 0);
    assert_string_equal(text_of(t.out, 0), "");
    term_close(&t);
    env_close(&e);

    /* --mobile: no question (the push is the credential); the run stops at
     * the empty transport - only the question count matters here. */
    env_open(&e);
    term_open(&t, "pw\n");
    (void)run_random(&e, NULL, "4", true);
    assert_int_equal((int)hem_tool_prompt_count(), 0);
    term_close(&t);
    env_close(&e);
}

/* The message on stdin of `sign` reaches the sign request unchanged: the
 * prompt reads the terminal, not stdin. */
static void test_sign_stdin_untouched(void **state)
{
    env_t e;
    term_t t;
    hem_sign_opts o;
    FILE *in = tmpfile();
    const fake_captured_request *r;
    (void)state;

    assert_non_null(in);
    fputs("pw-line-on-stdin\n", in);
    rewind(in);
    env_open(&e);
    term_open(&t, EJWT_FX_PASSPHRASE "\n");
    push_login(&e);
    push(&e, "{\"sign\":\"" ED_SIG_B64 "\"}");
    memset(&o, 0, sizeof o);
    o.kid = TEST_KID;
    o.alg = "Ed25519";
    o.format = HEM_SIGN_OUT_B64;
    o.out = e.out;
    o.err = e.err;
    o.in = in;
    assert_int_equal(hem_sign_run(e.ctx, &o), HEM_SIGN_OK);
    assert_int_equal((int)requests(&e), 3);
    r = fake_transport_request(e.fake, 2);
    /* base64("pw-line-on-stdin\n") */
    assert_string_equal((const char *)r->body,
                        "{\"kid\":\"" TEST_KID "\",\"msg\":"
                        "\"cHctbGluZS1vbi1zdGRpbgo=\",\"alg\":\"Ed25519\"}");
    assert_string_equal(text_of(e.out, 0), ED_SIG_B64 "\n");
    term_close(&t);
    env_close(&e);
    fclose(in);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ask_rules),
        cmocka_unit_test(test_command_logs_in_with_answer),
        cmocka_unit_test(test_command_refusals),
        cmocka_unit_test(test_sign_stdin_untouched),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
