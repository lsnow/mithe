#include "mux_stream.h"
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>

/* Fixed-size blocks bound metadata even for byte-at-a-time writes. Only the
 * first and last blocks of a nonempty queue can be partially occupied. */
#define BLOCK_BYTES 4096u
#define SPARE_BLOCKS 4u /* One maximum DATA payload per transport, not per ID. */

typedef struct block {
    struct block *next;
    uint16_t begin, end;
    uint8_t data[BLOCK_BYTES];
} block_t;

typedef struct {
    block_t *head, *tail;
    size_t bytes;
    bool sealed, done;
} stream_queue_t;

struct mux_stream {
    LIST_ENTRY(mux_stream) bucket;
    TAILQ_ENTRY(mux_stream) timer;
    uint64_t activity;
    uint32_t id;
    bool opening;
    stream_queue_t queue[2];
};

TAILQ_HEAD(timer_queue, mux_stream);
LIST_HEAD(stream_bucket, mux_stream);

struct mux_streams {
    bool server;
    uint32_t last_id;
    size_t count, limit, stream_limit, transport_limit;
    size_t buffered[2];
    block_t *spare;
    unsigned spare_count;
    uint64_t open_timeout, idle_timeout;
    struct timer_queue opening, established;
    struct stream_bucket buckets[];
};

static bool valid_direction(mux_direction_t dir)
{
    return dir == MUX_TX || dir == MUX_RX;
}

static mux_stream_t *lookup(const mux_streams_t *set, uint32_t id)
{
    if (!id) return NULL;
    mux_stream_t *s;
    LIST_FOREACH(s, &set->buckets[id % set->limit], bucket) {
        if (s->id == id) return s;
    }
    return NULL;
}

static block_t *take_block(mux_streams_t *set)
{
    block_t *block = set->spare;
    if (!block) return malloc(sizeof(*block));
    set->spare = block->next;
    set->spare_count--;
    return block;
}

static void recycle_block(mux_streams_t *set, block_t *block)
{
    if (!set->count || set->spare_count == SPARE_BLOCKS) {
        free(block);
        return;
    }
    /* Cached blocks never expose old payload: append resets both offsets
     * and initializes every byte before advancing the visible end. */
    block->next = set->spare;
    set->spare = block;
    set->spare_count++;
}

static void release_blocks(mux_streams_t *set, block_t *block)
{
    while (block) {
        block_t *next = block->next;
        recycle_block(set, block);
        block = next;
    }
}

static mux_stream_result_t remove_stream(mux_streams_t *set, mux_stream_t *s)
{
    struct timer_queue *timers = s->opening ? &set->opening : &set->established;
    LIST_REMOVE(s, bucket);
    TAILQ_REMOVE(timers, s, timer);
    set->count--;
    for (unsigned i = 0; i < 2; i++) {
        set->buffered[i] -= s->queue[i].bytes;
        release_blocks(set, s->queue[i].head);
    }
    if (!set->count) {
        release_blocks(set, set->spare);
        set->spare = NULL;
        set->spare_count = 0;
    }
    free(s);
    return MUX_STREAM_CLOSED;
}

mux_streams_t *mux_streams_new(const mux_config_t *cfg, bool server,
                               uint64_t open_timeout_ms, uint64_t idle_timeout_ms)
{
    if (!cfg || mux_config_error(cfg, server)) return NULL;
    size_t limit = (size_t)cfg->max_streams;
    mux_streams_t *set = calloc(1, sizeof(*set) + limit * sizeof(set->buckets[0]));
    if (!set) return NULL;
    set->server = server;
    set->limit = limit;
    set->stream_limit = (size_t)cfg->stream_window;
    set->transport_limit = (size_t)cfg->connection_window;
    set->open_timeout = open_timeout_ms;
    set->idle_timeout = idle_timeout_ms;
    TAILQ_INIT(&set->opening);
    TAILQ_INIT(&set->established);
    return set;
}

void mux_streams_free(mux_streams_t *set)
{
    if (!set) return;
    while (!TAILQ_EMPTY(&set->opening)) remove_stream(set, TAILQ_FIRST(&set->opening));
    while (!TAILQ_EMPTY(&set->established)) remove_stream(set, TAILQ_FIRST(&set->established));
    free(set);
}

size_t mux_streams_count(const mux_streams_t *set)
{
    return set->count;
}

size_t mux_streams_buffered(const mux_streams_t *set, mux_direction_t dir)
{
    return valid_direction(dir) ? set->buffered[dir] : 0;
}

mux_stream_state_t mux_stream_state(const mux_streams_t *set, uint32_t id)
{
    const mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_ABSENT;
    if (s->opening) return MUX_STREAM_OPENING;
    if (s->queue[MUX_TX].sealed && s->queue[MUX_RX].sealed) return MUX_STREAM_DRAINING;
    if (s->queue[MUX_TX].sealed) return MUX_STREAM_HALF_LOCAL;
    if (s->queue[MUX_RX].sealed) return MUX_STREAM_HALF_REMOTE;
    return MUX_STREAM_OPEN;
}

static mux_stream_result_t insert(mux_streams_t *set, uint32_t id, uint64_t now)
{
    if (set->count >= set->limit) return MUX_STREAM_LIMIT;
    mux_stream_t *s = calloc(1, sizeof(*s));
    if (!s) return MUX_STREAM_NOMEM;
    s->id = id;
    s->activity = now;
    s->opening = true;
    LIST_INSERT_HEAD(&set->buckets[id % set->limit], s, bucket);
    TAILQ_INSERT_TAIL(&set->opening, s, timer);
    set->count++;
    return MUX_STREAM_OK;
}

mux_stream_result_t mux_stream_create(mux_streams_t *set, uint64_t now, uint32_t *id)
{
    if (set->server || !id) return MUX_STREAM_INVALID;
    if (set->last_id == UINT32_MAX) return MUX_STREAM_EXHAUSTED;
    mux_stream_result_t result = insert(set, set->last_id + 1, now);
    if (result == MUX_STREAM_OK) *id = ++set->last_id;
    return result;
}

mux_stream_result_t mux_stream_accept(mux_streams_t *set, uint32_t id, uint64_t now)
{
    if (!set->server || !id || id <= set->last_id) return MUX_STREAM_INVALID;
    /* Even a refused remote OPEN has consumed its wire ID. */
    set->last_id = id;
    return insert(set, id, now);
}

/* A common timeout per class keeps queues ordered without scanning streams. */
static void touch(mux_streams_t *set, mux_stream_t *s, uint64_t now)
{
    if (now <= s->activity) return;
    s->activity = now;
    TAILQ_REMOVE(&set->established, s, timer);
    TAILQ_INSERT_TAIL(&set->established, s, timer);
}

mux_stream_result_t mux_stream_confirm(mux_streams_t *set, uint32_t id, uint64_t now)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    if (!s->opening) return MUX_STREAM_INVALID;
    TAILQ_REMOVE(&set->opening, s, timer);
    s->opening = false;
    s->activity = now;
    TAILQ_INSERT_TAIL(&set->established, s, timer);
    return MUX_STREAM_OK;
}

mux_stream_result_t mux_stream_reject(mux_streams_t *set, uint32_t id)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    return s->opening ? remove_stream(set, s) : MUX_STREAM_INVALID;
}

mux_stream_result_t mux_stream_reset(mux_streams_t *set, uint32_t id)
{
    mux_stream_t *s = lookup(set, id);
    return s ? remove_stream(set, s) : MUX_STREAM_UNKNOWN;
}

mux_stream_result_t mux_stream_direct_progress(mux_streams_t *set, uint32_t id,
                                              mux_direction_t dir, uint64_t now)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    if (s->opening || !valid_direction(dir) || s->queue[dir].sealed) return MUX_STREAM_INVALID;
    if (s->queue[dir].bytes) return MUX_STREAM_BLOCKED;
    touch(set, s, now);
    return MUX_STREAM_OK;
}

/* Allocate all missing blocks before touching the live queue. A failed
 * allocation leaves the current head span and both byte counters intact. */
static bool append_blocks(mux_streams_t *set, stream_queue_t *q, const uint8_t *data, size_t length)
{
    size_t room = q->tail ? BLOCK_BYTES - q->tail->end : 0;
    block_t *extra = NULL;
    while (room < length) {
        block_t *block = take_block(set);
        if (!block) {
            release_blocks(set, extra);
            return false;
        }
        block->begin = block->end = 0;
        block->next = extra;
        extra = block;
        room += BLOCK_BYTES;
    }
    while (length) {
        if (!q->tail || q->tail->end == BLOCK_BYTES) {
            block_t *block = extra;
            extra = block->next;
            block->next = NULL;
            if (q->tail) q->tail->next = block;
            else q->head = block;
            q->tail = block;
        }
        size_t n = BLOCK_BYTES - q->tail->end;
        if (n > length) n = length;
        memcpy(q->tail->data + q->tail->end, data, n);
        q->tail->end += n;
        data += n;
        length -= n;
    }
    return true;
}

mux_stream_result_t mux_stream_append(mux_streams_t *set, uint32_t id, mux_direction_t dir,
                                      const uint8_t *data, size_t length, uint64_t now)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    if (s->opening || !valid_direction(dir) || !data || !length) return MUX_STREAM_INVALID;
    stream_queue_t *q = &s->queue[dir];
    if (q->sealed) return MUX_STREAM_INVALID;
    if (length > set->stream_limit - q->bytes || length > set->transport_limit - set->buffered[dir]) {
        return MUX_STREAM_BLOCKED;
    }
    if (!append_blocks(set, q, data, length)) return MUX_STREAM_NOMEM;
    q->bytes += length;
    set->buffered[dir] += length;
    touch(set, s, now);
    return MUX_STREAM_OK;
}

size_t mux_stream_peek(const mux_streams_t *set, uint32_t id, mux_direction_t dir, const uint8_t **data)
{
    if (!data) return 0;
    *data = NULL;
    const mux_stream_t *s = lookup(set, id);
    if (!s || !valid_direction(dir)) return 0;
    const block_t *head = s->queue[dir].head;
    if (!head) return 0;
    *data = head->data + head->begin;
    return head->end - head->begin;
}

mux_stream_result_t mux_stream_consume(mux_streams_t *set, uint32_t id, mux_direction_t dir,
                                       size_t length, uint64_t now)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    if (!valid_direction(dir) || !length || length > s->queue[dir].bytes) return MUX_STREAM_INVALID;
    stream_queue_t *q = &s->queue[dir];
    q->bytes -= length;
    set->buffered[dir] -= length;
    while (length) {
        block_t *head = q->head;
        size_t n = head->end - head->begin;
        if (n > length) {
            head->begin += length;
            break;
        }
        length -= n;
        q->head = head->next;
        if (!q->head) q->tail = NULL;
        recycle_block(set, head);
    }
    touch(set, s, now);
    return MUX_STREAM_OK;
}

mux_stream_result_t mux_stream_fin(mux_streams_t *set, uint32_t id, mux_direction_t dir, uint64_t now)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    if (s->opening || !valid_direction(dir) || s->queue[dir].sealed) return MUX_STREAM_INVALID;
    s->queue[dir].sealed = true;
    touch(set, s, now);
    return MUX_STREAM_OK;
}

static bool fin_ready(const stream_queue_t *q)
{
    return q->sealed && !q->bytes && !q->done;
}

bool mux_stream_fin_ready(const mux_streams_t *set, uint32_t id, mux_direction_t dir)
{
    const mux_stream_t *s = lookup(set, id);
    return s && valid_direction(dir) && fin_ready(&s->queue[dir]);
}

mux_stream_result_t mux_stream_fin_done(mux_streams_t *set, uint32_t id, mux_direction_t dir, uint64_t now)
{
    mux_stream_t *s = lookup(set, id);
    if (!s) return MUX_STREAM_UNKNOWN;
    if (!valid_direction(dir) || !fin_ready(&s->queue[dir])) return MUX_STREAM_INVALID;
    s->queue[dir].done = true;
    if (s->queue[MUX_TX].done && s->queue[MUX_RX].done) return remove_stream(set, s);
    touch(set, s, now);
    return MUX_STREAM_OK;
}

static bool expired(const mux_stream_t *s, uint64_t timeout, uint64_t now)
{
    return s && timeout && now >= s->activity && now - s->activity >= timeout;
}

uint32_t mux_stream_expire_one(mux_streams_t *set, uint64_t now)
{
    mux_stream_t *s = TAILQ_FIRST(&set->opening);
    if (!expired(s, set->open_timeout, now)) {
        s = TAILQ_FIRST(&set->established);
        if (!expired(s, set->idle_timeout, now)) return 0;
    }
    uint32_t id = s->id;
    remove_stream(set, s);
    return id;
}
