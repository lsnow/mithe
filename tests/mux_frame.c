#include "mux_frame.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)

static const uint8_t ipv4[] = {1, 127, 0, 0, 1, 1, 187};
static const uint8_t ipv6[] = {4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80};
static const uint8_t name[] = {3, 3, 'a', '.', 'b', 0, 1};
static const uint8_t data[] = {0, 0xff, 3, 0, 4};
static const uint8_t nonce[] = {0, 1, 2, 3, 4, 5, 6, 7};
static const uint8_t delta[] = {0, 16, 0, 0};
static const uint8_t aggregate[] = {1, 0, 0, 0};
static const uint8_t reason[] = {8};
static const mux_frame_t frames[] = {
    {MUX_OPEN, 1, ipv4, sizeof(ipv4)}, {MUX_OPEN, 2, ipv6, sizeof(ipv6)},
    {MUX_OPEN, 3, name, sizeof(name)}, {MUX_OPEN_OK, 1, NULL, 0},
    {MUX_OPEN_ERROR, 2, reason, 1}, {MUX_DATA, 0x89abcdefu, data, sizeof(data)},
    {MUX_FIN, UINT32_MAX, NULL, 0}, {MUX_RESET, 3, NULL, 0},
    {MUX_WINDOW_UPDATE, 1, delta, 4}, {MUX_WINDOW_UPDATE, 0, aggregate, 4},
    {MUX_WINDOW_UPDATE, 1, aggregate, 4},
    {MUX_PING, 0, nonce, 8}, {MUX_PONG, 0, nonce, 8}, {MUX_GOAWAY, 0, delta, 4}
};
#define COUNT (sizeof(frames) / sizeof(frames[0]))

static void equal(const mux_frame_t *got, const mux_frame_t *want)
{
    CHECK(got->type == want->type && got->stream_id == want->stream_id);
    CHECK(got->length == want->length);
    if (want->length) CHECK(!memcmp(got->payload, want->payload, want->length));
    else CHECK(!got->payload);
}

static void check_splits(const mux_frame_t *want)
{
    uint8_t wire[MUX_FRAME_MAX + 2];
    size_t n = MUX_HEADER_SIZE + want->length;
    memset(wire, 0xa5, sizeof(wire));
    CHECK(!mux_frame_encode(wire + 1, n - 1, want));
    for (size_t i = 0; i < sizeof(wire); i++) CHECK(wire[i] == 0xa5);
    CHECK(mux_frame_encode(wire + 1, n, want) == n);
    CHECK(wire[0] == 0xa5 && wire[n + 1] == 0xa5);
    mux_decoder_t d = {0};
    for (size_t cut = 0; cut < n; cut++) {
        mux_frame_t got = {0};
        size_t used;
        CHECK(mux_frame_next(&d, wire + 1, cut, &used, &got) == MUX_FRAME_MORE);
        CHECK(used == cut && !got.type);
        CHECK(mux_frame_next(&d, wire + 1 + cut, n - cut, &used, &got) == MUX_FRAME_READY);
        CHECK(used == n - cut);
        equal(&got, want);
        if (want->length && cut <= MUX_HEADER_SIZE) CHECK(got.payload == wire + 1 + MUX_HEADER_SIZE);
    }
    CHECK(mux_decoder_finish(&d));
}

static void check_batch(void)
{
    uint8_t wire[512];
    size_t total = 0;
    for (size_t i = 0; i < COUNT; i++) {
        size_t n = mux_frame_encode(wire + total, sizeof(wire) - total, &frames[i]);
        CHECK(n > 0);
        total += n;
        check_splits(&frames[i]);
    }
    for (size_t chunk = 1; chunk <= total; chunk++) {
        mux_decoder_t d = {0};
        size_t offset = 0, index = 0;
        while (offset < total) {
            size_t end = offset + chunk < total ? offset + chunk : total;
            while (offset < end) {
                mux_frame_t got;
                size_t used;
                int rc = mux_frame_next(&d, wire + offset, end - offset, &used, &got);
                CHECK(used && used <= end - offset);
                offset += used;
                if (rc == MUX_FRAME_MORE) CHECK(offset == end);
                else {
                    CHECK(rc == MUX_FRAME_READY && index < COUNT);
                    equal(&got, &frames[index++]);
                }
            }
        }
        CHECK(index == COUNT && mux_decoder_finish(&d));
    }
}

static void check_wire(void)
{
    const uint8_t expected[] = {1, 4, 0, 5, 0x89, 0xab, 0xcd, 0xef, 0, 0xff, 3, 0, 4};
    uint8_t wire[sizeof(expected)];
    memcpy(wire, data, sizeof(data));
    mux_frame_t frame = {MUX_DATA, 0x89abcdefu, wire, sizeof(data)};
    CHECK(mux_frame_encode(wire, sizeof(wire), &frame) == sizeof(expected));
    CHECK(!memcmp(wire, expected, sizeof(expected)));
    for (size_t n = 0; n < sizeof(wire); n++) {
        mux_decoder_t d = {0};
        size_t used = 99;
        CHECK(mux_frame_next(&d, NULL, 0, &used, &frame) == MUX_FRAME_MORE && !used);
        CHECK(mux_frame_next(&d, wire, n, &used, &frame) == MUX_FRAME_MORE && used == n);
        CHECK(mux_decoder_finish(&d) == (n == 0));
        CHECK(mux_frame_next(&d, wire, sizeof(wire), &used, &frame) == MUX_FRAME_ERROR && !used);
    }
    uint8_t longest[259];
    memset(longest, 'a', sizeof(longest));
    longest[0] = 3;
    longest[1] = 255;
    check_splits(&(mux_frame_t){MUX_OPEN, 1, longest, sizeof(longest)});
    static uint8_t max[MUX_PAYLOAD_MAX];
    for (size_t i = 0; i < sizeof(max); i++) max[i] = (uint8_t)i;
    check_splits(&(mux_frame_t){MUX_DATA, UINT32_MAX, max, sizeof(max)});
    uint8_t direct[MUX_FRAME_MAX];
    frame = (mux_frame_t){MUX_DATA, UINT32_MAX, direct + MUX_HEADER_SIZE, sizeof(max)};
    memcpy(direct + MUX_HEADER_SIZE, max, sizeof(max));
    CHECK(mux_frame_encode(direct, sizeof(direct), &frame) == sizeof(direct));
    CHECK(!memcmp(direct + MUX_HEADER_SIZE, max, sizeof(max)));
    CHECK(!memcmp(direct, (uint8_t[]){1, 4, 0x3f, 0xf8, 255, 255, 255, 255}, MUX_HEADER_SIZE));
}

static void reject(const uint8_t *wire, size_t n)
{
    mux_decoder_t d = {0};
    mux_frame_t got = {0};
    size_t used;
    CHECK(mux_frame_next(&d, wire, n, &used, &got) == MUX_FRAME_ERROR);
    CHECK(!got.type && used <= n && !mux_decoder_finish(&d));
    CHECK(mux_frame_next(&d, wire, n, &used, &got) == MUX_FRAME_ERROR && !used);
}

static void invalid(unsigned type, uint32_t id, size_t length, const uint8_t *payload)
{
    uint8_t wire[512] = {1, (uint8_t)type, (uint8_t)(length >> 8), (uint8_t)length,
                         0, 0, 0, (uint8_t)id};
    mux_frame_t bad = {(mux_frame_type_t)type, id, payload, length};
    uint8_t dst[MUX_FRAME_MAX + 1] = {0};
    CHECK(!mux_frame_encode(dst, sizeof(dst), &bad) && dst[0] == 0);
    if (payload) memcpy(wire + MUX_HEADER_SIZE, payload, length);
    reject(wire, MUX_HEADER_SIZE + (payload ? length : 0));
}

static void check_errors(void)
{
    reject((const uint8_t[]){2, 4, 0, 1, 0, 0, 0, 1}, 8);
    invalid(0, 1, 0, NULL);
    invalid(255, 1, 0, NULL);
    for (size_t i = 0; i < COUNT; i++) {
        const mux_frame_t *f = &frames[i];
        if (f->type != MUX_WINDOW_UPDATE) invalid(f->type, !f->stream_id, f->length, f->payload);
        if (f->type != MUX_DATA && f->type != MUX_OPEN) invalid(f->type, f->stream_id, f->length + 1, NULL);
    }
    invalid(MUX_DATA, 1, 0, NULL);
    invalid(MUX_DATA, 1, MUX_PAYLOAD_MAX + 1, NULL);
    invalid(MUX_DATA, 1, 65535, NULL);
    invalid(MUX_OPEN, 1, 4, NULL);
    invalid(MUX_OPEN, 1, 260, NULL);
    invalid(MUX_OPEN, 1, 7, (const uint8_t[]){2, 1, 2, 3, 4, 0, 1});
    invalid(MUX_OPEN, 1, 7, (const uint8_t[]){1, 1, 2, 3, 4, 0, 0});
    invalid(MUX_OPEN, 1, 7, (const uint8_t[]){4, 1, 2, 3, 4, 0, 1});
    invalid(MUX_OPEN, 1, 7, (const uint8_t[]){3, 2, 'a', 'b', 'c', 0, 1});
    invalid(MUX_OPEN, 1, 7, (const uint8_t[]){3, 3, 'a', 0, 'c', 0, 1});
    invalid(MUX_OPEN_ERROR, 1, 1, (const uint8_t[]){0});
    invalid(MUX_OPEN_ERROR, 1, 1, (const uint8_t[]){9});
    invalid(MUX_WINDOW_UPDATE, 0, 4, (const uint8_t[]){0, 0, 0, 0});
    invalid(MUX_WINDOW_UPDATE, 0, 4, (const uint8_t[]){1, 0, 0, 1});
    invalid(MUX_WINDOW_UPDATE, 1, 4, (const uint8_t[]){1, 0, 0, 1});
    uint8_t dst[32];
    CHECK(!mux_frame_encode(dst, sizeof(dst), &(mux_frame_t){MUX_DATA, 1, data, SIZE_MAX}));
    CHECK(!mux_frame_encode(dst, sizeof(dst), &(mux_frame_t){MUX_DATA, 1, NULL, 1}));
}

int main(void)
{
    check_wire();
    check_batch();
    check_errors();
    puts("Mux v1 frames: wire format, split points, batches, EOF and malformed input OK");
    return 0;
}
