#include "mux_stream.h"
#include "mux_frame.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)
#define OK(expr) CHECK((expr) == MUX_STREAM_OK)
#define INVALID(expr) CHECK((expr) == MUX_STREAM_INVALID)
#define CLOSED(expr) CHECK((expr) == MUX_STREAM_CLOSED)

/* Fail exactly one allocation in the linked code, never in the production binary. */
static unsigned fail_at;
void *__real_malloc(size_t n);
void *__real_calloc(size_t n, size_t size);

void *__wrap_malloc(size_t n)
{
    if (fail_at && !--fail_at) return NULL;
    return __real_malloc(n);
}

void *__wrap_calloc(size_t n, size_t size)
{
    if (fail_at && !--fail_at) return NULL;
    return __real_calloc(n, size);
}

static uint8_t bytes[16384];

static void check_ids(void)
{
    mux_config_t cfg = mux_config_defaults(true);
    cfg.max_streams = 2;
    mux_streams_t *a = mux_streams_new(&cfg, true, 0, 0);
    mux_streams_t *b = mux_streams_new(&cfg, true, 0, 0);
    CHECK(a && b);
    uint32_t id = 0;
    INVALID(mux_stream_create(a, 0, &id));
    INVALID(mux_stream_accept(a, 0, 0));
    OK(mux_stream_accept(a, 1, 0));
    OK(mux_stream_accept(b, 1, 0));
    OK(mux_stream_accept(a, 3, 0)); /* Same bucket as 1. */
    INVALID(mux_stream_accept(a, 3, 0));
    INVALID(mux_stream_accept(a, 2, 0));
    CHECK(mux_stream_accept(a, 4, 0) == MUX_STREAM_LIMIT);
    CLOSED(mux_stream_reject(a, 1));
    CHECK(mux_stream_state(b, 1) == MUX_STREAM_OPENING);
    CHECK(mux_stream_state(a, 3) == MUX_STREAM_OPENING);
    INVALID(mux_stream_accept(a, 4, 1)); /* Refused ID cannot be replayed. */
    OK(mux_stream_accept(a, UINT32_MAX, 1));
    CLOSED(mux_stream_reset(a, UINT32_MAX));
    INVALID(mux_stream_accept(a, 1, 2));
    INVALID(mux_stream_accept(a, UINT32_MAX, 2));
    CHECK(mux_stream_reset(a, 1) == MUX_STREAM_UNKNOWN);
    CHECK(mux_streams_count(a) == 1);
    fail_at = 1;
    CHECK(mux_stream_accept(b, 2, 2) == MUX_STREAM_NOMEM);
    INVALID(mux_stream_accept(b, 2, 3));
    mux_streams_free(a);
    mux_streams_free(b);
}

static void check_drain(mux_streams_t *set, uint32_t id, mux_direction_t dir,
                        const uint8_t *expected, size_t length, uint64_t now)
{
    const uint8_t *span;
    while (length) {
        size_t n = mux_stream_peek(set, id, dir, &span);
        CHECK(n && n <= length && !memcmp(span, expected, n));
        if (n > 113) n = 113;
        OK(mux_stream_consume(set, id, dir, n, now));
        expected += n;
        length -= n;
    }
    CHECK(!mux_stream_peek(set, id, dir, &span) && !span);
}

static void check_buffers(void)
{
    mux_config_t cfg = mux_config_defaults(false);
    cfg.stream_window = sizeof(bytes);
    cfg.connection_window = sizeof(bytes) + 100;
    cfg.max_streams = 2;
    fail_at = 1;
    CHECK(!mux_streams_new(&cfg, false, 0, 0));
    mux_streams_t *set = mux_streams_new(&cfg, false, 0, 0);
    CHECK(set);
    uint32_t a = 0, b = 0, next = 0;
    INVALID(mux_stream_accept(set, 1, 0));
    INVALID(mux_stream_create(set, 0, NULL));
    fail_at = 1;
    CHECK(mux_stream_create(set, 0, &a) == MUX_STREAM_NOMEM && !a);
    OK(mux_stream_create(set, 0, &a));
    OK(mux_stream_create(set, 0, &b));
    CHECK(a == 1 && b == 2);
    CHECK(mux_stream_create(set, 0, &next) == MUX_STREAM_LIMIT && !next);
    INVALID(mux_stream_append(set, a, MUX_TX, bytes, 1, 0));
    INVALID(mux_stream_fin(set, a, MUX_RX, 0));
    OK(mux_stream_confirm(set, a, 0));
    OK(mux_stream_confirm(set, b, 0));
    INVALID(mux_stream_confirm(set, a, 0));
    INVALID(mux_stream_reject(set, b));
    INVALID(mux_stream_append(set, a, (mux_direction_t)2, bytes, 1, 0));
    INVALID(mux_stream_append(set, a, MUX_TX, NULL, 1, 0));
    INVALID(mux_stream_append(set, a, MUX_TX, bytes, 0, 0));
    CHECK(mux_stream_append(set, a, MUX_TX, bytes, SIZE_MAX, 0) == MUX_STREAM_BLOCKED);
    OK(mux_stream_append(set, a, MUX_TX, bytes, 37, 1));
    const uint8_t *saved, *span;
    CHECK(mux_stream_peek(set, a, MUX_TX, &saved) == 37);
    fail_at = 2; /* First extra block succeeds, second fails. */
    CHECK(mux_stream_append(set, a, MUX_TX, bytes + 37, sizeof(bytes) - 37, 2) == MUX_STREAM_NOMEM);
    CHECK(mux_streams_buffered(set, MUX_TX) == 37);
    CHECK(mux_stream_peek(set, a, MUX_TX, &span) == 37 && span == saved);
    OK(mux_stream_append(set, a, MUX_TX, bytes + 37, sizeof(bytes) - 37, 3));
    CHECK(!memcmp(saved, bytes, 37));
    CHECK(mux_stream_append(set, a, MUX_TX, bytes, 1, 3) == MUX_STREAM_BLOCKED);
    OK(mux_stream_append(set, b, MUX_TX, bytes, 100, 3));
    CHECK(mux_stream_append(set, b, MUX_TX, bytes, 1, 3) == MUX_STREAM_BLOCKED);
    OK(mux_stream_append(set, a, MUX_RX, bytes, sizeof(bytes), 3));
    INVALID(mux_stream_consume(set, a, MUX_TX, SIZE_MAX, 4));
    OK(mux_stream_consume(set, a, MUX_TX, 5000, 4));
    OK(mux_stream_append(set, b, MUX_TX, bytes + 100, 5000, 4));
    check_drain(set, a, MUX_TX, bytes + 5000, sizeof(bytes) - 5000, 5);
    CLOSED(mux_stream_reset(set, a));
    CHECK(mux_streams_buffered(set, MUX_RX) == 0 && mux_streams_buffered(set, MUX_TX) == 5100);
    check_drain(set, b, MUX_TX, bytes, 5100, 6);
    OK(mux_stream_create(set, 7, &next));
    CHECK(next == 3 && mux_streams_count(set) == 2);
    mux_streams_free(set);
}

static void check_fin(mux_direction_t first)
{
    mux_config_t cfg = mux_config_defaults(false);
    mux_streams_t *set = mux_streams_new(&cfg, false, 0, 0);
    mux_direction_t other = first == MUX_TX ? MUX_RX : MUX_TX;
    uint32_t id;
    CHECK(set);
    OK(mux_stream_create(set, 0, &id));
    OK(mux_stream_confirm(set, id, 1));
    CHECK(mux_stream_state(set, id) == MUX_STREAM_OPEN);
    INVALID(mux_stream_fin_done(set, id, first, 1));
    OK(mux_stream_append(set, id, first, bytes, 4097, 2));
    OK(mux_stream_fin(set, id, first, 3));
    CHECK(mux_stream_state(set, id) == (first == MUX_TX ? MUX_STREAM_HALF_LOCAL : MUX_STREAM_HALF_REMOTE));
    INVALID(mux_stream_fin(set, id, first, 3));
    INVALID(mux_stream_append(set, id, first, bytes, 1, 3));
    INVALID(mux_stream_fin_done(set, id, first, 3));
    CHECK(!mux_stream_fin_ready(set, id, first));
    OK(mux_stream_append(set, id, other, bytes, 1, 4));
    OK(mux_stream_fin(set, id, other, 4));
    CHECK(mux_stream_state(set, id) == MUX_STREAM_DRAINING);
    check_drain(set, id, other, bytes, 1, 5);
    CHECK(mux_stream_fin_ready(set, id, other));
    OK(mux_stream_fin_done(set, id, other, 5));
    CHECK(!mux_stream_fin_ready(set, id, other));
    INVALID(mux_stream_fin_done(set, id, other, 5));
    check_drain(set, id, first, bytes, 4097, 6);
    CHECK(mux_stream_fin_ready(set, id, first));
    CLOSED(mux_stream_fin_done(set, id, first, 6));
    CHECK(!mux_streams_count(set) && mux_stream_state(set, id) == MUX_STREAM_ABSENT);
    CHECK(mux_stream_fin(set, id, other, 7) == MUX_STREAM_UNKNOWN);
    mux_streams_free(set);
}

static void check_reuse(void)
{
    mux_config_t cfg = mux_config_defaults(true);
    mux_streams_t *set = mux_streams_new(&cfg, true, 0, 0);
    CHECK(set);
    for (uint32_t id = 1; id <= 2; id++) {
        OK(mux_stream_accept(set, id, 0));
        OK(mux_stream_confirm(set, id, 0));
    }
    /* Five discarded blocks leave four spares. Force the fifth allocation
     * to fail twice to verify both the cap and rollback of borrowed blocks. */
    OK(mux_stream_append(set, 1, MUX_RX, bytes, sizeof(bytes), 1));
    OK(mux_stream_append(set, 1, MUX_RX, bytes, 1, 1));
    CLOSED(mux_stream_reset(set, 1));
    static const uint8_t large[sizeof(bytes) + 1];
    for (int i = 0; i < 2; i++) {
        fail_at = 1;
        CHECK(mux_stream_append(set, 2, MUX_RX, large, sizeof(large), 2) == MUX_STREAM_NOMEM);
        CHECK(!fail_at && !mux_streams_buffered(set, MUX_RX));
    }
    fail_at = 1;
    for (unsigned i = 0; i < 100; i++) {
        size_t n = sizeof(bytes) - i;
        OK(mux_stream_append(set, 2, MUX_RX, bytes + i, n, 3));
        CHECK(mux_stream_direct_progress(set, 2, MUX_RX, 3) == MUX_STREAM_BLOCKED);
        check_drain(set, 2, MUX_RX, bytes + i, n, 3);
    }
    CHECK(fail_at == 1);
    fail_at = 0;
    CLOSED(mux_stream_reset(set, 2));
    OK(mux_stream_accept(set, 3, 4));
    OK(mux_stream_confirm(set, 3, 4));
    fail_at = 1;
    CHECK(mux_stream_append(set, 3, MUX_RX, bytes, 1, 4) == MUX_STREAM_NOMEM);
    CHECK(!fail_at); /* No cached blocks survived the idle transition. */
    mux_streams_free(set);
}

static void check_direct(mux_direction_t dir)
{
    mux_config_t cfg = mux_config_defaults(false);
    mux_streams_t *set = mux_streams_new(&cfg, false, 0, 10);
    uint32_t id;
    CHECK(set);
    OK(mux_stream_create(set, 0, &id));
    INVALID(mux_stream_direct_progress(set, id, dir, 1));
    OK(mux_stream_confirm(set, id, 2));
    OK(mux_stream_append(set, id, dir, bytes, 1, 3));
    CHECK(mux_stream_direct_progress(set, id, dir, 4) == MUX_STREAM_BLOCKED);
    OK(mux_stream_consume(set, id, dir, 1, 5));
    OK(mux_stream_fin(set, id, dir == MUX_TX ? MUX_RX : MUX_TX, 6));
    fail_at = 1;
    OK(mux_stream_direct_progress(set, id, dir, 12));
    CHECK(!mux_stream_expire_one(set, 16));
    OK(mux_stream_direct_progress(set, id, dir, 20));
    CHECK(!mux_stream_expire_one(set, 22));
    CHECK(fail_at == 1 && !mux_streams_buffered(set, dir));
    fail_at = 0;
    OK(mux_stream_fin(set, id, dir, 23));
    INVALID(mux_stream_direct_progress(set, id, dir, 24));
    CHECK(mux_stream_expire_one(set, 33) == id);
    CHECK(mux_stream_direct_progress(set, id, dir, 34) == MUX_STREAM_UNKNOWN);
    mux_streams_free(set);
}

static void check_timeouts(void)
{
    mux_config_t cfg = mux_config_defaults(true);
    mux_streams_t *set = mux_streams_new(&cfg, true, 5, 10);
    CHECK(set);
    for (uint32_t id = 1; id <= 4; id++) OK(mux_stream_accept(set, id, 1));
    OK(mux_stream_confirm(set, 1, 2));
    OK(mux_stream_confirm(set, 3, 2));
    OK(mux_stream_append(set, 1, MUX_RX, bytes, 7, 3));
    OK(mux_stream_fin(set, 3, MUX_TX, 4));
    OK(mux_stream_consume(set, 1, MUX_RX, 3, 5));
    CHECK(!mux_stream_expire_one(set, 5));
    CHECK(mux_stream_expire_one(set, 6) == 2);
    CHECK(mux_stream_expire_one(set, 6) == 4);
    CHECK(mux_stream_confirm(set, 2, 6) == MUX_STREAM_UNKNOWN);
    CHECK(!mux_stream_expire_one(set, 13));
    INVALID(mux_stream_fin(set, 3, MUX_TX, 13));
    CHECK(mux_stream_expire_one(set, 14) == 3);
    CHECK(mux_stream_expire_one(set, 15) == 1);
    CHECK(!mux_streams_buffered(set, MUX_RX) && !mux_streams_count(set));
    mux_streams_free(set);
    set = mux_streams_new(&cfg, true, 0, 0);
    CHECK(set);
    OK(mux_stream_accept(set, 1, 0));
    OK(mux_stream_accept(set, 2, 0));
    OK(mux_stream_confirm(set, 1, 1));
    OK(mux_stream_append(set, 1, MUX_TX, bytes, sizeof(bytes), 1));
    CHECK(!mux_stream_expire_one(set, UINT64_MAX));
    mux_streams_free(set); /* Both lists populated, including outstanding data. */
}

static void check_frames(void)
{
    mux_config_t cfg = mux_config_defaults(true);
    mux_streams_t *set = mux_streams_new(&cfg, true, 0, 0);
    CHECK(set);
    mux_decoder_t decoder = {0};
    uint8_t wire[512];
    for (uint32_t id = 1; id <= 8; id++) {
        OK(mux_stream_accept(set, id, 0));
        OK(mux_stream_confirm(set, id, 0));
    }
    for (size_t i = 0; i < 128; i++) {
        mux_frame_t f = {MUX_DATA, 1 + i % 8, bytes + i * 113, 113}, received;
        size_t n = mux_frame_encode(wire, sizeof(wire), &f), used;
        CHECK(n == 113 + MUX_HEADER_SIZE);
        CHECK(mux_frame_next(&decoder, wire, 17, &used, &received) == MUX_FRAME_MORE && used == 17);
        CHECK(mux_frame_next(&decoder, wire + 17, n - 17, &used, &received) == MUX_FRAME_READY);
        OK(mux_stream_append(set, received.stream_id, MUX_RX, received.payload, received.length, i));
    }
    CHECK(mux_decoder_finish(&decoder));
    for (size_t i = 0; i < 128; i++) {
        const uint8_t *data;
        uint32_t id = 1 + i % 8;
        CHECK(mux_stream_peek(set, id, MUX_RX, &data) >= 113);
        CHECK(!memcmp(data, bytes + i * 113, 113));
        OK(mux_stream_consume(set, id, MUX_RX, 113, 128 + i));
    }
    CHECK(!mux_streams_buffered(set, MUX_RX));
    mux_streams_free(set);
}

static void check_churn(void)
{
    mux_config_t cfg = mux_config_defaults(false);
    cfg.max_streams = 1024;
    mux_streams_t *set = mux_streams_new(&cfg, false, 0, 0);
    CHECK(set);
    uint32_t id;
    for (uint32_t round = 0; round < 100; round++) {
        for (uint32_t n = 1; n <= 1024; n++) {
            OK(mux_stream_create(set, round, &id));
            CHECK(id == round * 1024 + n);
            OK(mux_stream_confirm(set, id, round));
            if (n % 16 == 0) OK(mux_stream_append(set, id, MUX_TX, bytes, 1, round));
        }
        CHECK(mux_streams_count(set) == 1024);
        CHECK(mux_stream_create(set, round, &id) == MUX_STREAM_LIMIT);
        for (uint32_t n = 0; n < 1024; n++) {
            CLOSED(mux_stream_reset(set, round * 1024 + (n * 37 % 1024) + 1));
        }
        CHECK(!mux_streams_count(set) && !mux_streams_buffered(set, MUX_TX));
    }
    mux_streams_free(set);
}

int main(void)
{
    for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = (uint8_t)(i * 31 + i / 256);
    check_ids();
    check_buffers();
    check_fin(MUX_TX);
    check_fin(MUX_RX);
    check_reuse();
    check_direct(MUX_TX);
    check_direct(MUX_RX);
    check_timeouts();
    check_frames();
    check_churn();
    puts("Mux streams: lifecycle, direct I/O, block reuse, expiry, allocation rollback and 102400-stream churn OK");
    return 0;
}
