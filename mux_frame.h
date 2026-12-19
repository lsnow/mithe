#ifndef MUX_FRAME_H
#define MUX_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Private protocol, not a standard Trojan request. See docs/mux.md. */
#define MUX_FRAME_VERSION 1
#define MUX_HEADER_SIZE 8u
#define MUX_FRAME_MAX 16384u
#define MUX_PAYLOAD_MAX (MUX_FRAME_MAX - MUX_HEADER_SIZE)

typedef enum {
    MUX_OPEN = 1,
    MUX_OPEN_OK = 2,
    MUX_OPEN_ERROR = 3,
    MUX_DATA = 4,
    MUX_FIN = 5,
    MUX_RESET = 6,
    MUX_WINDOW_UPDATE = 7,
    MUX_PING = 8,
    MUX_PONG = 9,
    MUX_GOAWAY = 10
} mux_frame_type_t;

typedef struct {
    mux_frame_type_t type;
    uint32_t stream_id;
    const uint8_t *payload;
    size_t length;
} mux_frame_t;

typedef enum {
    MUX_FRAME_ERROR = -1,
    MUX_FRAME_MORE = 0,
    MUX_FRAME_READY = 1
} mux_frame_result_t;

/* One decoder per transport, not per stream. Zero initialization is sufficient.
 * No caller buffer is retained between calls. */
typedef struct {
    size_t used;
    bool stopped;
    uint8_t bytes[MUX_FRAME_MAX];
} mux_decoder_t;

/* Return the encoded size, or zero without modifying dst on error. */
size_t mux_frame_encode(uint8_t *dst, size_t capacity, const mux_frame_t *frame);

/* Consume at most one frame. Advance input by *consumed on MORE or READY.
 * Only READY populates frame. Its payload borrows input or decoder storage:
 * consume/copy it before reusing input or calling next again. ERROR is terminal. */
mux_frame_result_t mux_frame_next(mux_decoder_t *decoder, const uint8_t *input, size_t length,
                                  size_t *consumed, mux_frame_t *frame);

/* Stop the decoder at EOF. False means an error or a truncated frame. */
bool mux_decoder_finish(mux_decoder_t *decoder);

#endif
