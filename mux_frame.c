#include "mux_frame.h"
#include "mux.h"
#include <string.h>

/* The header can start at any byte offset in a TLS read. */
static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* Reject impossible lengths and scopes before waiting for the body. */
static bool valid_header(mux_frame_type_t type, uint32_t id, size_t length)
{
    switch (type) {
        case MUX_OPEN:
            return id && length >= 5 && length <= 259;
        case MUX_OPEN_OK:
        case MUX_FIN:
        case MUX_RESET:
            return id && !length;
        case MUX_OPEN_ERROR:
            return id && length == 1;
        case MUX_DATA:
            return id && length && length <= MUX_PAYLOAD_MAX;
        case MUX_WINDOW_UPDATE:
            return length == 4;
        case MUX_PING:
        case MUX_PONG:
            return !id && length == 8;
        case MUX_GOAWAY:
            return !id && length == 4;
        default:
            return false;
    }
}

/* OPEN carries exactly one SOCKS-style destination, never early stream data. */
static bool valid_target(const uint8_t *p, size_t n)
{
    if (!p[n - 2] && !p[n - 1]) return false;
    switch (p[0]) {
        case 1: return n == 7;
        case 4: return n == 19;
        case 3:
            if (n != 4u + p[1]) return false;
            for (size_t i = 2; i < n - 2; i++) {
                if (p[i] <= 0x20 || p[i] >= 0x7f) return false;
            }
            return true;
        default: return false;
    }
}

/* Called only after valid_header and with a complete payload. */
static bool valid_payload(const mux_frame_t *f)
{
    if (f->length && !f->payload) return false;
    switch (f->type) {
        case MUX_OPEN:
            return valid_target(f->payload, f->length);
        case MUX_OPEN_ERROR:
            return f->payload[0] >= 1 && f->payload[0] <= 8;
        case MUX_WINDOW_UPDATE: {
            uint32_t delta = read_u32(f->payload);
            return delta && delta <= (f->stream_id ? MUX_STREAM_WINDOW_MAX : MUX_CONNECTION_WINDOW_MAX);
        }
        default:
            return true;
    }
}

size_t mux_frame_encode(uint8_t *dst, size_t capacity, const mux_frame_t *frame)
{
    if (!dst || !frame || !valid_header(frame->type, frame->stream_id, frame->length) ||
        capacity < MUX_HEADER_SIZE + frame->length || !valid_payload(frame)) {
        return 0;
    }
    /* Allow callers to prepend a header to a payload already in dst. */
    if (frame->length && frame->payload != dst + MUX_HEADER_SIZE) {
        memmove(dst + MUX_HEADER_SIZE, frame->payload, frame->length);
    }
    dst[0] = MUX_FRAME_VERSION;
    dst[1] = (uint8_t)frame->type;
    dst[2] = (uint8_t)(frame->length >> 8);
    dst[3] = (uint8_t)frame->length;
    dst[4] = (uint8_t)(frame->stream_id >> 24);
    dst[5] = (uint8_t)(frame->stream_id >> 16);
    dst[6] = (uint8_t)(frame->stream_id >> 8);
    dst[7] = (uint8_t)frame->stream_id;
    return MUX_HEADER_SIZE + frame->length;
}

mux_frame_result_t mux_frame_next(mux_decoder_t *d, const uint8_t *input, size_t length,
                                  size_t *consumed, mux_frame_t *frame)
{
    if (consumed) *consumed = 0;
    if (!d || d->stopped) return MUX_FRAME_ERROR;
    if (!consumed || !frame || (!input && length)) goto error;
    if (!length) return MUX_FRAME_MORE;

    if (d->used < MUX_HEADER_SIZE) {
        size_t n = MUX_HEADER_SIZE - d->used;
        if (n > length) n = length;
        memcpy(d->bytes + d->used, input, n);
        d->used += n;
        *consumed = n;
        if (d->used < MUX_HEADER_SIZE) return MUX_FRAME_MORE;
        input += n;
        length -= n;
    }
    mux_frame_t f = {
        .type = (mux_frame_type_t)d->bytes[1],
        .stream_id = read_u32(d->bytes + 4),
        .length = (size_t)d->bytes[2] << 8 | d->bytes[3]
    };
    if (d->bytes[0] != MUX_FRAME_VERSION || !valid_header(f.type, f.stream_id, f.length)) goto error;

    if (d->used == MUX_HEADER_SIZE && length >= f.length) {
        /* A contiguous body needs no copy, even if the header was split. */
        f.payload = f.length ? input : NULL;
        *consumed += f.length;
    } else {
        size_t need = MUX_HEADER_SIZE + f.length - d->used;
        size_t n = length < need ? length : need;
        if (n) memcpy(d->bytes + d->used, input, n);
        d->used += n;
        *consumed += n;
        if (n < need) return MUX_FRAME_MORE;
        f.payload = d->bytes + MUX_HEADER_SIZE;
    }
    if (!valid_payload(&f)) goto error;
    *frame = f;
    d->used = 0;
    return MUX_FRAME_READY;

error:
    d->stopped = true;
    return MUX_FRAME_ERROR;
}

bool mux_decoder_finish(mux_decoder_t *d)
{
    if (!d || d->stopped) return false;
    d->stopped = true;
    return d->used == 0;
}
