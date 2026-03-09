#include "trojan.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* Simple session tracking for server side */
static simple_session_t *g_sessions = NULL;

/* Packet header for reassembly */
typedef struct {
    uint32_t session_id;
    uint32_t seq_num;
    uint32_t payload_len;
} packet_header_t;

simple_session_t *server_find_or_create_session(uint32_t session_id, int client_fd)
{
    /* Find existing session */
    simple_session_t *sess = g_sessions;
    while (sess) {
        if (sess->session_id == session_id) {
            sess->created = time(NULL);
            return sess;
        }
        sess = sess->next;
    }

    /* Create new session */
    sess = calloc(1, sizeof(simple_session_t));
    if (!sess) return NULL;

    sess->session_id = session_id;
    sess->client_fd = client_fd;
    sess->target_fd = -1;
    sess->seq_expected = 0;
    sess->packet_queue = NULL;
    sess->created = time(NULL);

    /* Add to list */
    sess->next = g_sessions;
    g_sessions = sess;

    LOG_INFO("Created session %u", session_id);
    return sess;
}

/* Insert packet into queue in sequence order */
static void session_queue_packet(simple_session_t *sess, uint32_t seq_num, const uint8_t *data, size_t len)
{
    packet_entry_t *entry = malloc(sizeof(packet_entry_t));
    if (!entry) return;

    entry->seq_num = seq_num;
    entry->data = malloc(len);
    if (!entry->data) {
        free(entry);
        return;
    }
    memcpy(entry->data, data, len);
    entry->len = len;
    entry->next = NULL;

    /* Insert in sorted order by seq_num */
    packet_entry_t **current = &sess->packet_queue;
    while (*current && (*current)->seq_num < seq_num) {
        current = &(*current)->next;
    }

    /* Check for duplicate */
    if (*current && (*current)->seq_num == seq_num) {
        LOG_WARN("Duplicate packet %u in session %u", seq_num, sess->session_id);
        free(entry->data);
        free(entry);
        return;
    }

    entry->next = *current;
    *current = entry;

    LOG_INFO("Queued packet %u (len=%zu) for session %u", seq_num, len, sess->session_id);
}

/* Process in-order packets and send to target */
static int session_process_packets(simple_session_t *sess)
{
    if (!sess || sess->target_fd < 0) return 0;

    int processed = 0;

    while (sess->packet_queue && sess->packet_queue->seq_num == sess->seq_expected) {
        packet_entry_t *pkt = sess->packet_queue;

        /* Send to target */
        ssize_t sent = send(sess->target_fd, pkt->data, pkt->len, MSG_NOSIGNAL);
        if (sent > 0) {
            processed++;
            sess->seq_expected++;
            LOG_INFO("Forwarded packet %u (len=%zu) to target for session %u",
                     pkt->seq_num, pkt->len, sess->session_id);
        } else {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                LOG_ERROR("Failed to send to target: %s", strerror(errno));
            }
            break;
        }

        /* Remove from queue */
        sess->packet_queue = pkt->next;
        free(pkt->data);
        free(pkt);
    }

    return processed;
}

/* Main function to handle incoming data with reassembly */
int server_handle_packet_with_reassembly(uint32_t session_id, uint32_t seq_num,
                                         const uint8_t *data, size_t len,
                                         int client_fd, const char *dest_addr, uint16_t dest_port)
{
    /* Find or create session */
    simple_session_t *sess = server_find_or_create_session(session_id, client_fd);
    if (!sess) {
        LOG_ERROR("Failed to create session %u", session_id);
        return -1;
    }

    /* Connect to target if not already connected */
    if (sess->target_fd < 0) {
        int target_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (target_fd < 0) {
            LOG_ERROR("Failed to create socket for target");
            return -1;
        }

        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(dest_port);
        inet_pton(AF_INET, dest_addr, &sin.sin_addr);

        if (connect(target_fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
            LOG_ERROR("Failed to connect to target %s:%d: %s", dest_addr, dest_port, strerror(errno));
            close(target_fd);
            return -1;
        }

        int flags = fcntl(target_fd, F_GETFL, 0);
        fcntl(target_fd, F_SETFL, flags | O_NONBLOCK);

        sess->target_fd = target_fd;
        LOG_INFO("Connected to target %s:%d for session %u", dest_addr, dest_port, session_id);
    }

    /* Check if this is the expected packet */
    if (seq_num == sess->seq_expected) {
        /* Send immediately */
        ssize_t sent = send(sess->target_fd, data, len, MSG_NOSIGNAL);
        if (sent > 0) {
            sess->seq_expected++;
            LOG_INFO("Forwarded packet %u (len=%zu) immediately to target for session %u",
                     seq_num, len, session_id);

            /* Process any queued packets that are now in order */
            session_process_packets(sess);
            return 0;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* Target not ready, queue it */
                session_queue_packet(sess, seq_num, data, len);
                return 0;
            }
            LOG_ERROR("Failed to send to target: %s", strerror(errno));
            return -1;
        }
    } else if (seq_num > sess->seq_expected) {
        /* Future packet, queue it */
        LOG_INFO("Out-of-order packet %u (expected %u), queuing for session %u",
                 seq_num, sess->seq_expected, session_id);
        session_queue_packet(sess, seq_num, data, len);
        return 0;
    } else {
        /* Duplicate or old packet, ignore */
        LOG_WARN("Old/duplicate packet %u (expected %u) for session %u",
                 seq_num, sess->seq_expected, session_id);
        return 0;
    }
}

void server_cleanup_expired_sessions(void)
{
    time_t now = time(NULL);
    simple_session_t **current = &g_sessions;

    while (*current) {
        simple_session_t *sess = *current;
        if (now - sess->created > 60) {  /* 60 second timeout */
            LOG_INFO("Cleanup expired session %u", sess->session_id);

            /* Free queued packets */
            packet_entry_t *pkt = sess->packet_queue;
            while (pkt) {
                packet_entry_t *next = pkt->next;
                free(pkt->data);
                free(pkt);
                pkt = next;
            }

            *current = sess->next;
            if (sess->target_fd >= 0) {
                close(sess->target_fd);
            }
            free(sess);
        } else {
            current = &(*current)->next;
        }
    }
}
