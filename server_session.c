#include "experimental_pool.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* Session management for server side with packet reassembly */
static simple_session_t *g_sessions = NULL;
static uint32_t g_next_session_id = 1;

/* Simple packet header from client */
typedef struct {
    uint32_t session_id;
} client_packet_header_t;

static simple_session_t *session_create(uint32_t session_id, int client_fd)
{
    simple_session_t *sess = calloc(1, sizeof(simple_session_t));
    if (!sess) {
        LOG_ERROR("Failed to allocate session");
        return NULL;
    }

    sess->session_id = session_id;
    sess->client_fd = client_fd;
    sess->target_fd = -1;
    sess->seq_expected = 0;
    sess->packet_queue = NULL;
    sess->created = time(NULL);

    /* Add to list */
    sess->next = g_sessions;
    g_sessions = sess;

    LOG_INFO("Created session %u for client fd %d", session_id, client_fd);
    return sess;
}

void session_destroy(simple_session_t *sess)
{
    if (!sess) return;

    /* Free queued packets */
    packet_entry_t *pkt = sess->packet_queue;
    while (pkt) {
        packet_entry_t *next = pkt->next;
        free(pkt->data);
        free(pkt);
        pkt = next;
    }

    /* Close target connection */
    if (sess->target_fd >= 0) {
        close(sess->target_fd);
    }

    /* Remove from list */
    simple_session_t **current = &g_sessions;
    while (*current) {
        if (*current == sess) {
            *current = sess->next;
            break;
        }
        current = &(*current)->next;
    }

    LOG_INFO("Destroyed session %u", sess->session_id);
    free(sess);
}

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
    return session_create(session_id, client_fd);
}

static int session_connect_target(simple_session_t *sess, const char *dest_addr, uint16_t dest_port)
{
    if (!sess || !dest_addr) return -1;

    int target_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (target_fd < 0) {
        LOG_ERROR("Failed to create socket for target: %s", strerror(errno));
        return -1;
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(dest_port);
    
    if (inet_pton(AF_INET, dest_addr, &sin.sin_addr) <= 0) {
        LOG_ERROR("Invalid target address: %s", dest_addr);
        close(target_fd);
        return -1;
    }

    /* Set non-blocking */
    int flags = fcntl(target_fd, F_GETFL, 0);
    fcntl(target_fd, F_SETFL, flags | O_NONBLOCK);

    /* Try to connect (may return EINPROGRESS) */
    int ret = connect(target_fd, (struct sockaddr *)&sin, sizeof(sin));
    if (ret < 0 && errno != EINPROGRESS) {
        LOG_ERROR("Failed to connect to target %s:%d: %s", dest_addr, dest_port, strerror(errno));
        close(target_fd);
        return -1;
    }

    sess->target_fd = target_fd;
    LOG_INFO("Connected to target %s:%d for session %u", dest_addr, dest_port, sess->session_id);
    return 0;
}

static void session_queue_packet(simple_session_t *sess, uint32_t seq_num, const uint8_t *data, size_t len)
{
    if (!sess || !data || len == 0) return;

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

static int session_process_queued_packets(simple_session_t *sess)
{
    if (!sess || sess->target_fd < 0) return 0;

    int processed = 0;

    while (sess->packet_queue && sess->packet_queue->seq_num == sess->seq_expected) {
        packet_entry_t *pkt = sess->packet_queue;

        ssize_t sent = send(sess->target_fd, pkt->data, pkt->len, MSG_NOSIGNAL);
        if (sent > 0) {
            processed++;
            sess->seq_expected++;
            LOG_INFO("Sent queued packet %u (len=%zu) to target for session %u",
                     pkt->seq_num, pkt->len, sess->session_id);
        } else if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;  /* Try again later */
            }
            LOG_ERROR("Failed to send to target: %s", strerror(errno));
            return -1;
        }

        /* Remove from queue */
        sess->packet_queue = pkt->next;
        free(pkt->data);
        free(pkt);
    }

    return processed;
}

/* Main function to handle packet from client with connection pool support */
int server_handle_pooled_data(uint32_t session_id, const uint8_t *data, size_t len,
                               int client_fd, const char *dest_addr, uint16_t dest_port)
{
    if (!data || len == 0) return -1;

    /* Find or create session */
    simple_session_t *sess = server_find_or_create_session(session_id, client_fd);
    if (!sess) {
        LOG_ERROR("Failed to find/create session %u", session_id);
        return -1;
    }

    /* Connect to target if not connected */
    if (sess->target_fd < 0) {
        if (session_connect_target(sess, dest_addr, dest_port) < 0) {
            LOG_ERROR("Failed to connect target for session %u", session_id);
            session_destroy(sess);
            return -1;
        }
    }

    /* Send data to target (for pool mode, we treat all data as in-order for simplicity) */
    ssize_t sent = send(sess->target_fd, data, len, MSG_NOSIGNAL);
    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            /* Queue for later */
            session_queue_packet(sess, sess->seq_expected, data, len);
            return 0;
        }
        LOG_ERROR("Failed to send to target: %s", strerror(errno));
        return -1;
    }

    sess->seq_expected++;
    sess->created = time(NULL);

    LOG_INFO("Forwarded %zu bytes to target for session %u", len, session_id);
    return 0;
}

/* Cleanup expired sessions */
void server_cleanup_expired_sessions(void)
{
    time_t now = time(NULL);
    simple_session_t *sess = g_sessions;

    while (sess) {
        simple_session_t *next = sess->next;
        
        /* Timeout after 60 seconds of inactivity */
        if (now - sess->created > 60) {
            LOG_INFO("Session %u expired, cleaning up", sess->session_id);
            session_destroy(sess);
        }
        
        sess = next;
    }
}

/* Get target fd for epoll (for non-blocking I/O) */
int server_session_get_target_fd(uint32_t session_id)
{
    simple_session_t *sess = g_sessions;
    while (sess) {
        if (sess->session_id == session_id) {
            return sess->target_fd;
        }
        sess = sess->next;
    }
    return -1;
}

/* Handle data from target (to be sent back to client) */
int server_handle_target_response(uint32_t session_id, int target_fd)
{
    simple_session_t *sess = g_sessions;
    while (sess) {
        if (sess->session_id == session_id && sess->target_fd == target_fd) {
            break;
        }
        sess = sess->next;
    }

    if (!sess) {
        LOG_WARN("No session found for target fd %d", target_fd);
        return -1;
    }

    /* Read data from target */
    uint8_t buffer[16384];
    ssize_t n = recv(target_fd, buffer, sizeof(buffer), 0);
    if (n <= 0) {
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_ERROR("Failed to read from target: %s", strerror(errno));
        }
        return n;
    }

    /* Send back to client (need to add header for pool mode) */
    /* For simplicity, send directly. In full implementation, would go through pool */
    ssize_t sent = send(sess->client_fd, buffer, n, MSG_NOSIGNAL);
    if (sent < 0) {
        LOG_ERROR("Failed to send to client: %s", strerror(errno));
        return -1;
    }

    LOG_INFO("Forwarded %zd bytes from target to client for session %u", n, session_id);
    return sent;
}
