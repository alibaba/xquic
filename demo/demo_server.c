/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <memory.h>
#include <stdlib.h>
#include <fcntl.h>
#include <event2/event.h>
#include <signal.h>
#include <inttypes.h>
#include <xquic/xquic_typedef.h>
#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>
#include <ctype.h>
#include "../tests/platform.h"

#ifndef XQC_SYS_WINDOWS
#include <unistd.h>
#include <sys/wait.h>
#include <netinet/in.h>
#else
#include "../tests/getopt.h"
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"event.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Bcrypt.lib")
#pragma comment(lib, "crypt32")
#endif


#include "common.h"
#include "xqc_demo_event.h"
#include "xqc_hq.h"
#ifdef XQC_ENABLE_MOQT_DEMO
#include "xqc_moqt_demo.h"
#endif
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
#include "xqc_webtrans_interop.h"
#endif
#ifdef XQC_ENABLE_WEBTRANSPORT
#include "xqc_wt_echo_server.h"
#endif




#define XQC_PACKET_TMP_BUF_LEN 1500
#define MAX_BUF_SIZE (100*1024*1024)
/*
 * the most datagrams that one readable event processes: the event loop acts
 * on a SIGTERM and runs its other events between two batches, and the
 * persistent read event reads the rest of a busy queue
 */
#define XQC_DEMO_SVR_RECV_BATCH 256

/**
 * ============================================================================
 * the network config definition section
 * network config is those arguments about socket connection
 * all configuration on network should be put under this section
 * ============================================================================
 */

#define DEFAULT_IP   "127.0.0.1"
#define DEFAULT_PORT 8443

typedef struct xqc_demo_svr_net_config_s {

    /* server addr info */
    struct sockaddr addr;
    int     addr_len;
    char    ip[64];
    short   port;

    /* ipv4 or ipv6 */
    int     ipv6;

    /* congestion control algorithm */
    CC_TYPE cc;     /* congestion control algorithm */
    int     pacing; /* is pacing on */

    /* idle persist timeout */
    int     conn_timeout;

    /* the preferred addresses offered, and listened on (RFC 9000 9.6) */
    xqc_server_preferred_address_t preferred_addr;
} xqc_demo_svr_net_config_t;



/**
 * ============================================================================
 * the quic config definition section
 * quic config is those arguments about quic connection
 * all configuration on network should be put under this section
 * ============================================================================
 */

#define SESSION_TICKET_KEY_FILE     "session_ticket.key"
#define SESSION_TICKET_KEY_BUF_LEN  2048
typedef struct xqc_demo_svr_quic_config_s {
#ifdef XQC_ENABLE_WEBTRANSPORT
    int webtransport;
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    int wt_draft_version;
#endif
#endif

    /* cipher config */
    char cipher_suit[CIPHER_SUIT_LEN];
    char groups[TLS_GROUPS_LEN];

    /* 0-rtt config */
    int  stk_len;                           /* session ticket len */
    char stk[SESSION_TICKET_KEY_BUF_LEN];   /* session ticket buf */

    /* retry */
    int  retry_on;

    /* dummy mode */
    int  dummy_mode;

    /* multipath */
    int  multipath;

    /* multipath version */
    int  multipath_version;
    
    int  max_initial_paths;
    /* support interop test */
    int is_interop_mode;

    /* ack on any path */
    int  mp_ack_on_any_path;

    /* scheduler */
    char mp_sched[32];

    uint32_t reinjection;

    uint64_t keyupdate_pkt_threshold;
    uint64_t least_available_cid_count;

    size_t max_pkt_sz;
} xqc_demo_svr_quic_config_t;


/**
 * ============================================================================
 * the environment config definition section
 * environment config is those arguments about IO inputs and outputs
 * all configuration on environment should be put under this section
 * ============================================================================
 */

#define LOG_PATH "slog.log"
#define KEY_PATH "skeys.log"
#define SOURCE_DIR  "."
#define PRIV_KEY_PATH "server.key"
#define CERT_PEM_PATH "server.crt"



/* environment config */
typedef struct xqc_demo_svr_env_config_s {
    /* log path */
    char    log_path[PATH_LEN];
    int     log_level;

    /* source file dir */
    char    source_file_dir[RESOURCE_LEN];

    /* tls certs */
    char    priv_key_path[PATH_LEN];
    char    cert_pem_path[PATH_LEN];

    /* key export */
    int     key_output_flag;
    char    key_out_path[PATH_LEN];
} xqc_demo_svr_env_config_t;


typedef struct xqc_demo_svr_args_s {
    /* network args */
    xqc_demo_svr_net_config_t    net_cfg;

    /* quic args */
    xqc_demo_svr_quic_config_t   quic_cfg;

    /* environment args */
    xqc_demo_svr_env_config_t    env_cfg;
} xqc_demo_svr_args_t;



typedef struct xqc_demo_svr_ctx_s {
    struct event_base   *eb;

    xqc_engine_t        *engine;
    struct event        *ev_engine;
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    struct event        *ev_wt_datagram;
#endif

    /* ipv4 server */
    int                 fd;
    struct sockaddr_in  local_addr;
    socklen_t           local_addrlen;
    struct event        *ev_socket;

    /* ipv6 server */
    int                 fd6;
    struct sockaddr_in6 local_addr6;
    socklen_t           local_addrlen6;
    struct event        *ev_socket6;

    /* the sockets of the IPv4 and the IPv6 preferred addresses, or -1 */
    int           pa_fd[2];
    struct event *ev_pa_socket[2];

    /* used to remember fd type to send stateless reset */
    int                 current_fd;

    int                 log_fd;
    int                 keylog_fd;

    xqc_demo_svr_args_t *args;
} xqc_demo_svr_ctx_t;


typedef struct xqc_demo_svr_user_conn_s {
    struct event           *ev_timeout;
    struct sockaddr_in6     peer_addr;
    socklen_t               peer_addrlen;
    xqc_cid_t               cid;
    xqc_demo_svr_ctx_t     *ctx;
    /* the connection, of which user_conn is the transport user_data */
    xqc_connection_t       *conn;
} xqc_demo_svr_user_conn_t;

typedef struct xqc_demo_svr_resource_s {
    FILE       *fp;
    off_t       total_len;      /* total len of file */
    off_t       total_offset;   /* total sent offset of file */
    char       *buf;            /* send buf */
    int         buf_size;       /* send buf size */
    int         buf_len;        /* send buf len */
    int         buf_offset;     /* send buf offset */
} xqc_demo_svr_resource_t;


#define REQ_BUF_SIZE        2048
#define REQ_H3_BODY_SIZE    1024 * 1024
typedef struct xqc_demo_svr_user_stream_s {
    xqc_hq_request_t           *hq_request;
    xqc_h3_request_t           *h3_request;

    // uint64_t            send_offset;
    int                         header_sent;
    int                         header_recvd;
    size_t                      send_body_len;
    size_t                      recv_body_len;
    char                       *recv_buf;

    // xqc_demo_svr_user_conn_t         *conn;
    xqc_demo_svr_resource_t     res;  /* resource info */
} xqc_demo_svr_user_stream_t;


/* the global unique server context */
xqc_demo_svr_ctx_t svr_ctx;

#ifdef XQC_ENABLE_WEBTRANSPORT
static void xqc_demo_svr_wt_schedule(void *user_data);

static void
xqc_demo_svr_wt_schedule(void *user_data)
{
    xqc_demo_svr_ctx_t *ctx = user_data;
    struct timeval delay = {0, 1000};

    event_add(ctx->ev_engine, &delay);
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    if (ctx->ev_wt_datagram) {
        event_add(ctx->ev_wt_datagram, &delay);
    }
#endif
}



#endif

/******************************************************************************
 *                   start of engine callback functions                       *
 ******************************************************************************/

void
xqc_demo_svr_set_event_timer(xqc_usec_t wake_after, void *eng_user_data)
{
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t *)eng_user_data;

    xqc_demo_arm_timer(ctx->ev_engine, wake_after);
}


int
xqc_demo_svr_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
    void *eng_user_data)
{
    DEBUG;

    return 0;
}

/**
 * start of server keylog functions
 */
int
xqc_demo_svr_open_log_file(xqc_demo_svr_ctx_t *ctx)
{
    ctx->log_fd = open(ctx->args->env_cfg.log_path, (O_WRONLY | O_APPEND | O_CREAT), 0644);
    if (ctx->log_fd <= 0) {
        return -1;
    }
    return 0;
}

int
xqc_demo_svr_close_log_file(xqc_demo_svr_ctx_t *ctx)
{
    if (ctx->log_fd <= 0) {
        return -1;
    }
    close(ctx->log_fd);
    return 0;
}

void
xqc_demo_svr_write_log_file(xqc_log_level_t lvl, const void *buf, size_t size, void *eng_user_data)
{
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t*)eng_user_data;
    if (ctx->log_fd <= 0) {
        return;
    }

    int write_len = write(ctx->log_fd, buf, size);
    if (write_len < 0) {
        printf("write log failed, errno: %d\n", get_sys_errno());
        return;
    }
    write_len = write(ctx->log_fd, line_break, 1);
    if (write_len < 0) {
        printf("write log failed, errno: %d\n", get_sys_errno());
    }
}

void
xqc_demo_svr_write_qlog_file(qlog_event_importance_t imp, const void *buf, size_t size, void *eng_user_data)
{
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t*)eng_user_data;
    if (ctx->log_fd <= 0) {
        return;
    }

    int write_len = write(ctx->log_fd, buf, size);
    if (write_len < 0) {
        printf("write qlog failed, errno: %d\n", get_sys_errno());
        return;
    }
    write_len = write(ctx->log_fd, line_break, 1);
    if (write_len < 0) {
        printf("write qlog failed, errno: %d\n", get_sys_errno());
    }
}

/**
 * start of server keylog functions
 */
int
xqc_demo_svr_open_keylog_file(xqc_demo_svr_ctx_t *ctx)
{
    ctx->keylog_fd = open(ctx->args->env_cfg.key_out_path, (O_WRONLY | O_APPEND | O_CREAT), 0644);
    printf("%s %d\n", ctx->args->env_cfg.key_out_path, ctx->keylog_fd);
    if (ctx->keylog_fd <= 0) {
        return -1;
    }

    return 0;
}

int
xqc_demo_svr_close_keylog_file(xqc_demo_svr_ctx_t *ctx)
{
    if (ctx->keylog_fd <= 0) {
        return -1;
    }
    close(ctx->keylog_fd);
    ctx->keylog_fd = 0;
    return 0;
}

void
xqc_demo_svr_keylog_cb(const xqc_cid_t *scid, const char *line, void *eng_user_data)
{
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t*)eng_user_data;
    if (ctx->keylog_fd <= 0) {
        printf("write keys error!\n");
        return;
    }

    int write_len = write(ctx->keylog_fd, line, strlen(line));
    if (write_len < 0) {
        printf("write keys failed, errno: %d\n", get_sys_errno());
        return;
    }
    write_len = write(ctx->keylog_fd, line_break, 1);
    if (write_len < 0) {
        printf("write keys failed, errno: %d\n", get_sys_errno());
    }
}


/******************************************************************************
 *                   start of common callback functions                       *
 ******************************************************************************/
void
xqc_demo_svr_tls_key_cb(char *key, void *conn_user_data)
{
    xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t*)conn_user_data;
    if (user_conn->ctx->args->env_cfg.key_output_flag
        && strlen(user_conn->ctx->args->env_cfg.key_out_path))
    {
        FILE* pkey = fopen(user_conn->ctx->args->env_cfg.key_out_path, "a+");
        if (NULL == pkey) {
            return;
        }

        fprintf(pkey, key);
        fclose(pkey);
    }
}


void
xqc_demo_svr_conn_update_cid_notify(xqc_connection_t *conn, const xqc_cid_t *retire_cid,
    const xqc_cid_t *new_cid, void *user_data)
{
    // xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t *)user_data;
    // memcpy(&user_conn->cid, new_cid, sizeof(*new_cid));
}

/******************************************************************************
 *                              common functions                              *
 ******************************************************************************/

void
xqc_demo_svr_close_user_stream_resource(xqc_demo_svr_user_stream_t * user_stream)
{
    if (user_stream->res.buf) {
        free(user_stream->res.buf);
        user_stream->res.buf = NULL;
    }

    if (user_stream->res.fp)
    {
        fclose(user_stream->res.fp);
        user_stream->res.fp = NULL;
    }
}


/******************************************************************************
 *                       start of hq callback functions                       *
 ******************************************************************************/

int
xqc_demo_svr_hq_conn_create_notify(xqc_hq_conn_t *hqc, const xqc_cid_t *cid, void *conn_user_data)
{
    DEBUG;
    xqc_demo_svr_user_conn_t *user_conn = calloc(1, sizeof(xqc_demo_svr_user_conn_t));
    xqc_hq_conn_set_user_data(hqc, user_conn);

    /* set ctx */
    user_conn->ctx = &svr_ctx;
    memcpy(&user_conn->cid, cid, sizeof(*cid));

    /* set addr info */
    xqc_hq_conn_get_peer_addr(hqc, (struct sockaddr *)&user_conn->peer_addr, 
                              sizeof(user_conn->peer_addr), &user_conn->peer_addrlen);

    /* the write callbacks find the connection, as with http/3 */
    user_conn->conn = xqc_engine_get_conn_by_scid(svr_ctx.engine, cid);
    if (user_conn->conn != NULL) {
        xqc_conn_set_transport_user_data(user_conn->conn, user_conn);
    }

    return 0;
}

int
xqc_demo_svr_hq_conn_close_notify(xqc_hq_conn_t *conn, const xqc_cid_t *cid, void *conn_user_data)
{
    DEBUG;

    if (conn_user_data == &svr_ctx) {
        return 0;
    }

    xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t*)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, cid);
    printf("send_count:%u, lost_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
            "early_data_flag:%d, conn_err:%d, ack_info:%s, path_info:%s\n", stats.send_count,
            stats.lost_count, stats.tlp_count, stats.recv_count, stats.srtt,
            stats.early_data_flag, stats.conn_err, stats.ack_info, stats.conn_info);
    free(user_conn);
    user_conn = NULL;

    return 0;
}

void
xqc_demo_svr_hq_conn_handshake_finished(xqc_hq_conn_t *conn, void *conn_user_data)
{
    DEBUG;
    // printf("xqc_demo_svr_conn_handshake_finished, user_data: %p, conn: %p\n", conn_user_data, conn);
    xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t *)conn_user_data;
}


int
xqc_demo_svr_send_rsp_resource(xqc_demo_svr_user_stream_t *user_stream, char *data, ssize_t len,
    int fin)
{
    ssize_t ret = xqc_hq_request_send_rsp(user_stream->hq_request, data, len, fin);
    if (ret == -XQC_EAGAIN) {
        ret = 0;
    }

    return ret;
}

int
xqc_demo_svr_hq_req_create_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    xqc_demo_svr_user_stream_t *user_stream = calloc(1, sizeof(xqc_demo_svr_user_stream_t));
    user_stream->hq_request = hqr;

    xqc_hq_request_set_user_data(hqr, user_stream);

    user_stream->recv_buf = calloc(1, REQ_BUF_SIZE);

    return 0;
}

int
xqc_demo_svr_hq_req_close_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    xqc_demo_svr_user_stream_t *user_stream = (xqc_demo_svr_user_stream_t*)req_user_data;
    free(user_stream);
    return 0;
}

/**
 * send buf utill EAGAIN
 * [return] > 0: finish send; 0: not finished
 */
int
xqc_demo_svr_hq_send_file(xqc_hq_request_t *hqr, xqc_demo_svr_user_stream_t *user_stream)
{
    int ret = 0;
    xqc_demo_svr_resource_t *res = &user_stream->res;

    /* a response without data, for an empty or a missing file: a FIN */
    if (res->total_len == 0) {
        ret = xqc_hq_request_send_rsp(hqr, (const uint8_t *)"", 0, 1);
        if (ret == -XQC_EAGAIN) {
            /* the next write notification sends it */
            return 0;
        }
        return ret < 0 ? -1 : 1;
    }

    while (res->total_offset < res->total_len) {   /* still have bytes to be sent */
        char *send_buf = NULL;  /* the buf need to be send */
        int send_len = 0;       /* len of the the buf gonna be sent */
        if (res->buf_offset < res->buf_len) {
            /* prev buf not sent completely, continue send from last offset */
            send_buf = res->buf + res->buf_offset;
            send_len = res->buf_len - res->buf_offset;

        } else {
            /* prev buf sent, read new buf and send */
            res->buf_offset = 0;

            if (!svr_ctx.args->quic_cfg.dummy_mode) {
                res->buf_len = fread(res->buf, 1, res->buf_size, res->fp);
                if (res->buf_len <= 0) {
                    return -1;
                }
                
            } else {
                res->buf_len = res->total_len - res->total_offset;
                res->buf_len = res->buf_len > res->buf_size ? res->buf_size : res->buf_len;
                memset(res->buf, 'D', res->buf_len);
            }

            send_buf = res->buf;
            send_len = res->buf_len;
        }

        /* send buf */
        int fin = send_len + res->total_offset == res->total_len ? 1 : 0;
        ret = xqc_demo_svr_send_rsp_resource(user_stream, send_buf, send_len, fin);
        if (ret > 0) {
            res->buf_offset += ret;
            res->total_offset += ret;

        } else if (ret == 0) {
            break;

        } else {
            printf("send file data failed!!: ret: %d\n", ret);
            return -1;
        }
    }

    return res->total_offset == res->total_len;
}


void
xqc_demo_svr_handle_hq_request(xqc_demo_svr_user_stream_t *user_stream, xqc_hq_request_t *hqr,
    char *resource, ssize_t len)
{
    int ret = 0;

    if (!svr_ctx.args->quic_cfg.dummy_mode) {
        /* format file path */
        char file_path[PATH_LEN] = {0};
        snprintf(file_path, sizeof(file_path), "%s%s", svr_ctx.args->env_cfg.source_file_dir, resource);
        user_stream->res.fp = fopen(file_path, "rb");
        if (NULL == user_stream->res.fp) {
            printf("error open file [%s]\n", file_path);
            /* HTTP/0.9 has no status: the response is empty */
            xqc_demo_svr_hq_send_file(hqr, user_stream);
            return;
        }
        /* get total len */
        fseek(user_stream->res.fp, 0, SEEK_END);
#ifdef XQC_SYS_WINDOWS
        user_stream->res.total_len = ftell(user_stream->res.fp);
#else
        user_stream->res.total_len = ftello(user_stream->res.fp);
#endif
        fseek(user_stream->res.fp, 0, SEEK_SET);

    } else {
        user_stream->res.total_len = atoi(resource + 1);
        if (user_stream->res.total_len == 0) {
            user_stream->res.total_len = 1;
        }
    }

    // printf("open file[%s] suc, user_conn: %p\n", file_path, user_stream->conn);

    /* create buf */
    user_stream->res.buf = (char *)malloc(READ_FILE_BUF_LEN);
    if (NULL == user_stream->res.buf) {
        printf("error create resource buf\n");
        goto handle_error;
    }
    user_stream->res.buf_size = READ_FILE_BUF_LEN;


    /* begin to send file */
    ret = xqc_demo_svr_hq_send_file(hqr, user_stream);
    if (ret == 0) {
        return;
    }

handle_error:
    xqc_demo_svr_close_user_stream_resource(user_stream);
}


int
xqc_demo_svr_hq_req_read_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    unsigned char fin = 0;
    xqc_demo_svr_user_stream_t *user_stream = (xqc_demo_svr_user_stream_t *)req_user_data;
    ssize_t read;
    do {
        char *buf = user_stream->recv_buf + user_stream->recv_body_len;
        size_t buf_size = REQ_BUF_SIZE - user_stream->recv_body_len;
        read = xqc_hq_request_recv_req(hqr, buf, buf_size, &fin);
        if (read == -XQC_EAGAIN) {
            break;

        } else if (read < 0) {
            printf("xqc_stream_recv error %zd\n", read);
            return 0;
        }

        user_stream->recv_body_len += read;
    } while (read > 0 && !fin);

    if (fin) {
        xqc_demo_svr_handle_hq_request(user_stream, hqr, user_stream->recv_buf,
            user_stream->recv_body_len);
    }

    return 0;
}


int
xqc_demo_svr_hq_req_write_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    //printf("xqc_demo_svr_hq_req_write_notify user_data: %p\n", user_data);
    xqc_demo_svr_user_stream_t *user_stream = (xqc_demo_svr_user_stream_t*)req_user_data;
    int ret = xqc_demo_svr_hq_send_file(hqr, user_stream);
    if (ret != 0) {
        /* error or finish, close user_stream */
        xqc_demo_svr_close_user_stream_resource(user_stream);
    }

    return 0;
}



/******************************************************************************
 *                     start of http/3 callback functions                     *
 ******************************************************************************/

int
xqc_demo_svr_h3_conn_create_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid,
    void *conn_user_data)
{
    DEBUG;
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t*)conn_user_data;

    xqc_demo_svr_user_conn_t *user_conn = calloc(1, sizeof(xqc_demo_svr_user_conn_t));
    user_conn->ctx = &svr_ctx;
    xqc_h3_conn_set_user_data(h3_conn, user_conn);

/*
    printf("xqc_demo_svr_h3_conn_create_notify, user_conn: %p, h3_conn: %p, ctx: %p\n", user_conn,
        h3_conn, ctx);
*/
    xqc_h3_conn_get_peer_addr(h3_conn, (struct sockaddr *)&user_conn->peer_addr,
                              sizeof(user_conn->peer_addr), &user_conn->peer_addrlen);

    memcpy(&user_conn->cid, cid, sizeof(*cid));
    /* user_conn is also the transport user_data of the connection */
    user_conn->conn = xqc_h3_conn_get_xqc_conn(h3_conn);
    return 0;
}


int
xqc_demo_svr_h3_conn_close_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid,
    void *conn_user_data)
{
    DEBUG;
    xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t*)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, cid);
    printf("send_count:%u, lost_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
            "early_data_flag:%d, conn_err:%d, ack_info:%s, path_info:%s\n", stats.send_count,
            stats.lost_count, stats.tlp_count, stats.recv_count, stats.srtt,
            stats.early_data_flag, stats.conn_err, stats.ack_info, stats.conn_info);

    free(user_conn);
    user_conn = NULL;
    return 0;
}


void 
xqc_demo_svr_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *conn_user_data)
{
    DEBUG;
    xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t *)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, &user_conn->cid);
}


int
xqc_demo_svr_h3_request_create_notify(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    DEBUG;
/*
    printf("xqc_demo_svr_h3_request_create_notify, h3_request: %p, strm_user_data: %p\n",
        h3_request, strm_user_data);
*/
    xqc_demo_svr_user_stream_t *user_stream = calloc(1, sizeof(*user_stream));
    user_stream->h3_request = h3_request;

    // user_stream->conn = (xqc_demo_svr_user_conn_t*)strm_user_data;

    xqc_h3_request_set_user_data(h3_request, user_stream);
    user_stream->recv_buf = calloc(1, REQ_BUF_SIZE);

    return 0;
}


int
xqc_demo_svr_h3_request_close_notify(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    DEBUG;
    xqc_request_stats_t stats = xqc_h3_request_get_stats(h3_request);
    printf("cwnd_blocked:%"PRIu64"\n", stats.cwnd_blocked_ms);

    xqc_demo_svr_user_stream_t *user_stream = (xqc_demo_svr_user_stream_t*)strm_user_data;
    xqc_demo_svr_close_user_stream_resource(user_stream);
    free(user_stream);

    return 0;
}


void
xqc_demo_svr_set_rsp_header_value_str(xqc_http_headers_t *rsp_hdrs, H3_HDR_TYPE hdr_type, char *v)
{
    rsp_hdrs->headers[hdr_type].value.iov_base = v;
    rsp_hdrs->headers[hdr_type].value.iov_len = strlen(v);
}


void
xqc_demo_svr_set_rsp_header_value_int(xqc_http_headers_t *rsp_hdrs, H3_HDR_TYPE hdr_type, int v)
{
    sprintf(rsp_hdrs->headers[hdr_type].value.iov_base, "%d", v);
    rsp_hdrs->headers[hdr_type].value.iov_len = strlen(
        (char *)rsp_hdrs->headers[hdr_type].value.iov_base);
}


int
xqc_demo_svr_request_send_body(xqc_demo_svr_user_stream_t *user_stream, char *data, ssize_t len,
    int fin)
{
    ssize_t ret = xqc_h3_request_send_body(user_stream->h3_request, data, len, fin);
    if (ret == -XQC_EAGAIN) {
        ret = 0;
    }
    return ret;
}


int
xqc_demo_svr_send_body(xqc_demo_svr_user_stream_t *user_stream)
{
    int ret = 0;
    xqc_demo_svr_resource_t *res = &user_stream->res;
    while (res->total_offset < res->total_len) {    /* still have bytes to be sent */
        char *send_buf = NULL;  /* the buf need to be sent */
        int send_len = 0;       /* len of the the buf gonna be sent */
        if (res->buf_offset < res->buf_len) {
            /* prev buf not sent completely, continue send from last offset */
            send_buf = res->buf + res->buf_offset;
            send_len = res->buf_len - res->buf_offset;

        } else {
            /* prev buf sent, read new buf and send */
            res->buf_offset = 0;
            if (!svr_ctx.args->quic_cfg.dummy_mode) {
                res->buf_len = fread(res->buf, 1, res->buf_size, res->fp);
                if (res->buf_len <= 0) {
                    return -1;
                }

            } else {
                res->buf_len = res->total_len - res->total_offset;
                res->buf_len = res->buf_len > res->buf_size ? res->buf_size : res->buf_len;
                memset(res->buf, 'D', res->buf_len);
            }

            send_buf = res->buf;
            send_len = res->buf_len;
        }

        /* send buf */
        int fin = send_len + res->total_offset == res->total_len ? 1 : 0;
        ret = xqc_demo_svr_request_send_body(user_stream, send_buf, send_len, fin);

        if (ret > 0) {
            res->buf_offset += ret;
            res->total_offset += ret;

        } else if (ret == 0) {
            break;

        } else {
            printf("send file data failed!!: ret: %d\n", ret);
            return -1;
        }
    }

    return res->total_offset == res->total_len;
}


int
xqc_demo_svr_handle_h3_request(xqc_demo_svr_user_stream_t *user_stream,
    xqc_http_headers_t *req_hdrs)
{
    DEBUG;
    ssize_t ret = 0;

    /* response header buf list */
    char rsp_hdr_buf[H3_HDR_CNT][RSP_HDR_BUF_LEN];
    xqc_http_header_t rsp_hdr[] = {
        {
            .name = {.iov_base = ":status", .iov_len = 7},
            .value = {.iov_base = rsp_hdr_buf[H3_HDR_STATUS], .iov_len = 0},
            .flags = 0,
        },
        {
            .name = {.iov_base = "content-type", .iov_len = 12},
            .value = {.iov_base = "text/plain", .iov_len = 10},
            .flags = 0,
        },
        {
            .name = {.iov_base = "content-length", .iov_len = 14},
            .value = {.iov_base = rsp_hdr_buf[H3_HDR_CONTENT_LENGTH], .iov_len = 0},
            .flags = 0,
        }
    };
    /* response header */
    xqc_http_headers_t rsp_hdrs;
    rsp_hdrs.headers = rsp_hdr;
    rsp_hdrs.count = sizeof(rsp_hdr) / sizeof(rsp_hdr[0]);

    if (!svr_ctx.args->quic_cfg.dummy_mode) {
        /* format file path */
        char file_path[PATH_LEN] = {0};
        snprintf(file_path, sizeof(file_path), "%s%s", 
                svr_ctx.args->env_cfg.source_file_dir, user_stream->recv_buf);
        user_stream->res.fp = fopen(file_path, "rb");
        if (NULL == user_stream->res.fp) {
            printf("error open file [%s]\n", file_path);
            xqc_demo_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_STATUS, 404);
            goto h3_handle_error;
        }
        /* get total len */
        fseek(user_stream->res.fp, 0, SEEK_END);
#ifdef XQC_SYS_WINDOWS
        user_stream->res.total_len = ftell(user_stream->res.fp);
#else
        user_stream->res.total_len = ftello(user_stream->res.fp);
#endif
        fseek(user_stream->res.fp, 0, SEEK_SET);

    } else {
        user_stream->res.total_len = atoi(user_stream->recv_buf + 1);
        if (user_stream->res.total_len == 0) {
            user_stream->res.total_len = 1;
        }
    }

    /* create buf */
    user_stream->res.buf = (char *)malloc(READ_FILE_BUF_LEN);
    if (NULL == user_stream->res.buf) {
        printf("error create response buf\n");
        xqc_demo_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_STATUS, 500);
        goto h3_handle_error;
    }
    user_stream->res.buf_size = READ_FILE_BUF_LEN;


    xqc_demo_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_CONTENT_LENGTH,
        user_stream->res.total_len);
    xqc_demo_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_STATUS, 200);

    /* send header first */
    if (user_stream->header_sent == 0) {
        /* the headers end the response of an empty file */
        ret = xqc_h3_request_send_headers(user_stream->h3_request, &rsp_hdrs,
                                          user_stream->res.total_len == 0);
        if (ret < 0) {
            printf("xqc_h3_request_send_headers error %zd\n", ret);
            return ret;
        } else {
            printf("xqc_h3_request_send_headers success size=%zd\n", ret);
            user_stream->header_sent = 1;
        }
    }

    /* begin to send file */
    ret = xqc_demo_svr_send_body(user_stream);
    if (ret == 0) {
        return 0;
    }

h3_handle_error:
    xqc_demo_svr_close_user_stream_resource(user_stream);

    /* a 404 or 500 status without content ends the response */
    if (user_stream->header_sent == 0) {
        xqc_demo_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_CONTENT_LENGTH,
                                              0);
        ret = xqc_h3_request_send_headers(user_stream->h3_request, &rsp_hdrs,
                                          1);
        if (ret < 0) {
            printf("xqc_h3_request_send_headers error %zd\n", ret);
        } else {
            user_stream->header_sent = 1;
        }
    }
    return -1;
}


int
xqc_demo_svr_h3_request_read_notify(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
    void *strm_user_data)
{
    DEBUG;
    int ret;
    unsigned char fin = 0;
    xqc_demo_svr_user_stream_t *user_stream = (xqc_demo_svr_user_stream_t *)strm_user_data;

    /* recv headers */
    xqc_http_headers_t *headers = NULL;
    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers == NULL) {
            printf("xqc_h3_request_recv_headers error\n");
            return -1;
        }

        /* print headers */
        for (int i = 0; i < headers->count; i++) {
            /* save path */
            if (strcmp((char *)headers->headers[i].name.iov_base, ":path") == 0) {
                strncpy(user_stream->recv_buf, (char *)headers->headers[i].value.iov_base,
                    headers->headers[i].value.iov_len);
            }
            printf("%s = %s\n", (char *)headers->headers[i].name.iov_base,
                (char *)headers->headers[i].value.iov_base);
        }

        /* TODO: if recv headers once for all? */
        user_stream->header_recvd = 1;

    } else if (flag & XQC_REQ_NOTIFY_READ_BODY) {   /* recv body */
        char buff[4096] = {0};
        size_t buff_size = 4096;
        ssize_t read = 0;
        ssize_t read_sum = 0;
        do {
            read = xqc_h3_request_recv_body(h3_request, buff, buff_size, &fin);
            if (read == -XQC_EAGAIN) {
                break;

            } else if (read < 0) {
                printf("xqc_h3_request_recv_body error %zd\n", read);
                return 0;
            }

            read_sum += read;
            user_stream->recv_body_len += read;
        } while (read > 0 && !fin);

        printf("xqc_h3_request_recv_body read:%zd, offset:%zu, fin:%d\n", read_sum,
            user_stream->recv_body_len, fin);
    }

    /*
     * the request ends with a FIN that came alone, after the headers and
     * body were read: answer it then
     */
    if ((flag & XQC_REQ_NOTIFY_READ_EMPTY_FIN) && user_stream->header_recvd) {
        fin = 1;
    }

    if (fin) {
        xqc_demo_svr_handle_h3_request(user_stream, headers);
    }

    return 0;
}


int
xqc_demo_svr_h3_request_write_notify(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    DEBUG;
    xqc_demo_svr_user_stream_t *user_stream = (xqc_demo_svr_user_stream_t *)strm_user_data;
    int ret = xqc_demo_svr_send_body(user_stream);

    return ret;
}


/******************************************************************************
 *                     start of socket operation function                     *
 ******************************************************************************/

/*
 * With preferred addresses, a datagram goes from the socket of the local
 * address of its connection, which xquic sets to a preferred address for
 * what it sends from there (RFC 9000 Section 9.6.2), or else from the
 * socket of the family of the peer; without, from the socket that received
 * last.
 */
static int
xqc_demo_svr_send_fd(void *conn_user_data, const struct sockaddr *peer_addr)
{
    xqc_demo_svr_ctx_t             *ctx = &svr_ctx;
    xqc_demo_svr_user_conn_t       *user_conn = conn_user_data;
    xqc_server_preferred_address_t *pa;
    struct sockaddr_in6             local;
    socklen_t                       local_len;

    if (ctx->pa_fd[0] < 0 && ctx->pa_fd[1] < 0) {
        return ctx->current_fd;
    }

    /* before the connection is created, the user_data is ctx */
    pa = &ctx->args->net_cfg.preferred_addr;
    if (conn_user_data != NULL && conn_user_data != ctx
        && user_conn->conn != NULL
        && xqc_conn_get_local_addr(user_conn->conn, (struct sockaddr *)&local,
                                   sizeof(local), &local_len)
               == XQC_OK)
    {
        if (ctx->pa_fd[0] >= 0 && local_len == sizeof(pa->ipv4)
            && memcmp(&local, &pa->ipv4, sizeof(pa->ipv4)) == 0)
        {
            return ctx->pa_fd[0];
        }

        if (ctx->pa_fd[1] >= 0 && local_len == sizeof(pa->ipv6)
            && memcmp(&local, &pa->ipv6, sizeof(pa->ipv6)) == 0)
        {
            return ctx->pa_fd[1];
        }
    }

    return peer_addr->sa_family == AF_INET6 ? ctx->fd6 : ctx->fd;
}

ssize_t
xqc_demo_svr_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *conn_user_data)
{
    ssize_t res;

    xqc_demo_svr_user_conn_t *user_conn = (xqc_demo_svr_user_conn_t *)conn_user_data;

    int fd = xqc_demo_svr_send_fd(conn_user_data, peer_addr);

    do {
        set_sys_errno(0);
        res = sendto(fd, buf, size, 0, peer_addr, peer_addrlen);
        if (res < 0) {
            printf("xqc_demo_svr_write_socket err %zd %s, fd: %d\n", 
                res, strerror(get_sys_errno()), fd);
            if (get_sys_errno() == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        }
    } while ((res < 0) && (get_sys_errno() == EINTR));

    return res;
}

ssize_t
xqc_demo_svr_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size, 
    const struct sockaddr *peer_addr,socklen_t peer_addrlen, void *conn_user_data)
{
    return xqc_demo_svr_write_socket(buf, size, peer_addr, peer_addrlen, conn_user_data);
}

void
xqc_demo_svr_socket_write_handler(xqc_demo_svr_ctx_t *ctx, int fd)
{
    DEBUG
}

void
xqc_demo_svr_socket_read_handler(xqc_demo_svr_ctx_t *ctx, int fd)
{
    DEBUG;
    ssize_t recv_sum = 0;
    struct sockaddr_in6 peer_addr;
    socklen_t peer_addrlen = sizeof(peer_addr);
    ssize_t recv_size = 0;
    unsigned char packet_buf[XQC_PACKET_TMP_BUF_LEN];
    int                 recv_cnt = 0;

    ctx->current_fd = fd;

    do {
        recv_size = recvfrom(fd, packet_buf, sizeof(packet_buf), 0,
                             (struct sockaddr *) &peer_addr, &peer_addrlen);
        if (recv_size < 0 && get_sys_errno() == EAGAIN) {
            break;
        }

        if (recv_size < 0) {
            printf("!!!!!!!!!recvfrom: recvmsg = %zd err=%s\n", recv_size, strerror(get_sys_errno()));
            break;
        }
        recv_sum += recv_size;

        uint64_t recv_time = xqc_now();
        xqc_int_t ret = xqc_engine_packet_process(ctx->engine, packet_buf, recv_size,
                                      (struct sockaddr *)(&ctx->local_addr), ctx->local_addrlen,
                                      (struct sockaddr *)(&peer_addr), peer_addrlen,
                                      (xqc_usec_t)recv_time, ctx);
        if (ret != XQC_OK) {
            printf("server_read_handler: packet process err, ret: %d\n", ret);
            return;
        }
    } while (recv_size > 0 && ++recv_cnt < XQC_DEMO_SVR_RECV_BATCH);

finish_recv:
    // printf("recvfrom size:%zu\n", recv_sum);
    xqc_engine_finish_recv(ctx->engine);
}


static void
xqc_demo_svr_socket_event_callback(int fd, short what, void *arg)
{
    //DEBUG;
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t *)arg;
    if (what & EV_WRITE) {
        xqc_demo_svr_socket_write_handler(ctx, fd);

    } else if (what & EV_READ) {
        xqc_demo_svr_socket_read_handler(ctx, fd);

    } else {
        printf("event callback: fd=%d, what=%d\n", fd, what);
        exit(1);
    }
}

/*
 * The datagrams that reach a preferred address, given to xquic with that
 * local address (RFC 9000 Section 9.6.2)
 */
static void
xqc_demo_svr_pa_socket_event_callback(int fd, short what, void *arg)
{
    xqc_demo_svr_ctx_t             *ctx = (xqc_demo_svr_ctx_t *)arg;
    xqc_server_preferred_address_t *pa = &ctx->args->net_cfg.preferred_addr;
    struct sockaddr                *local_addr = (struct sockaddr *)&pa->ipv4;
    socklen_t                       local_addrlen = sizeof(pa->ipv4);
    struct sockaddr_in6             peer_addr;
    socklen_t                       peer_addrlen;
    unsigned char                   buf[XQC_PACKET_TMP_BUF_LEN];
    ssize_t                         size;
    int                             i;

    if (!(what & EV_READ)) {
        return;
    }

    if (fd == ctx->pa_fd[1]) {
        local_addr = (struct sockaddr *)&pa->ipv6;
        local_addrlen = sizeof(pa->ipv6);
    }

    for (i = 0; i < XQC_DEMO_SVR_RECV_BATCH; i++) {
        peer_addrlen = sizeof(peer_addr);
        size = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer_addr,
                        &peer_addrlen);
        if (size < 0) {
            break;
        }

        xqc_engine_packet_process(ctx->engine, buf, size, local_addr,
                                  local_addrlen, (struct sockaddr *)&peer_addr,
                                  peer_addrlen, xqc_now(), ctx);
    }

    xqc_engine_finish_recv(ctx->engine);
}

/* create socket and bind port */
static int
xqc_demo_svr_init_socket(int family, uint16_t port, 
        struct sockaddr *local_addr, socklen_t local_addrlen)
{
    int size;
    int opt_reuseaddr;
    int flags = 1;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        printf("create socket failed, errno: %d\n", get_sys_errno());
        return -1;
    }

    /* non-block */
#ifdef XQC_SYS_WINDOWS
    if (ioctlsocket(fd, FIONBIO, &flags) == SOCKET_ERROR) {
		goto err;
	}
#else
    if (fcntl(fd, F_SETFL, O_NONBLOCK) == -1) {
        printf("set socket nonblock failed, errno: %d\n", get_sys_errno());
        goto err;
    }
#endif

    /* reuse port */
    opt_reuseaddr = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt_reuseaddr, sizeof(opt_reuseaddr)) < 0) {
        printf("setsockopt failed, errno: %d\n", get_sys_errno());
        goto err;
    }

    /* send/recv buffer size */
    size = 1 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(int)) < 0) {
        printf("setsockopt failed, errno: %d\n", get_sys_errno());
        goto err;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(int)) < 0) {
        printf("setsockopt failed, errno: %d\n", get_sys_errno());
        goto err;
    }

    /* bind port */
    if (bind(fd, local_addr, local_addrlen) < 0) {
        printf("bind socket failed, family: %d, errno: %d, %s\n", family, 
            get_sys_errno(), strerror(get_sys_errno()));
        goto err;
    }

    return fd;

err:
    close(fd);
    return -1;
}

static int
xqc_demo_svr_create_socket(xqc_demo_svr_ctx_t *ctx, xqc_demo_svr_net_config_t* cfg)
{
    /* ipv4 socket */
    memset(&ctx->local_addr, 0, sizeof(ctx->local_addr));
    ctx->local_addr.sin_family = AF_INET;
    ctx->local_addr.sin_port = htons(cfg->port);
    ctx->local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    ctx->local_addrlen = sizeof(ctx->local_addr);
    ctx->fd = xqc_demo_svr_init_socket(AF_INET, cfg->port, (struct sockaddr*)&ctx->local_addr, 
        ctx->local_addrlen);
    printf("create ipv4 socket fd: %d\n", ctx->fd);

    /* ipv6 socket */
    memset(&ctx->local_addr6, 0, sizeof(ctx->local_addr6));
    ctx->local_addr6.sin6_family = AF_INET6;
    ctx->local_addr6.sin6_port = htons(cfg->port);
    ctx->local_addr6.sin6_addr = in6addr_any;
    ctx->local_addrlen6 = sizeof(ctx->local_addr6);
    ctx->fd6 = xqc_demo_svr_init_socket(AF_INET6, cfg->port, (struct sockaddr*)&ctx->local_addr6, 
        ctx->local_addrlen6);
    printf("create ipv6 socket fd: %d\n", ctx->fd6);

    if (!ctx->fd && !ctx->fd6) {
        return -1;
    }

    return 0;
}

/* a socket bound to each preferred address of -X */
static int
xqc_demo_svr_create_pa_sockets(xqc_demo_svr_ctx_t *ctx, struct event_base *eb)
{
    xqc_server_preferred_address_t *pa = &ctx->args->net_cfg.preferred_addr;
    struct sockaddr                *addr[2]
        = {(struct sockaddr *)&pa->ipv4, (struct sockaddr *)&pa->ipv6};
    socklen_t addrlen[2] = {sizeof(pa->ipv4), sizeof(pa->ipv6)};
    int       family[2] = {AF_INET, AF_INET6};
    int       i;

    for (i = 0; i < 2; i++) {
        if (addr[i]->sa_family != family[i]) {
            continue;
        }

        ctx->pa_fd[i]
            = xqc_demo_svr_init_socket(family[i], 0, addr[i], addrlen[i]);
        if (ctx->pa_fd[i] < 0) {
            return -1;
        }

        ctx->ev_pa_socket[i]
            = event_new(eb, ctx->pa_fd[i], EV_READ | EV_PERSIST,
                        xqc_demo_svr_pa_socket_event_callback, ctx);
        event_add(ctx->ev_pa_socket[i], NULL);
        printf("create preferred address socket fd: %d\n", ctx->pa_fd[i]);
    }

    return 0;
}

static void
xqc_demo_svr_engine_callback(int fd, short what, void *arg)
{
    xqc_demo_svr_ctx_t *ctx = (xqc_demo_svr_ctx_t *) arg;

    xqc_engine_main_logic(ctx->engine);
}


#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
static void
xqc_demo_svr_wt_datagram_callback(int fd, short what, void *arg)
{
    xqc_demo_svr_ctx_t *ctx = arg;

    xqc_wt_interop_datagram_tick();
    xqc_engine_main_logic(ctx->engine);
}
#endif


void
xqc_demo_svr_usage(int argc, char *argv[])
{
    char *prog = argv[0];
    char *const slash = strrchr(prog, '/');
    if (slash) {
        prog = slash + 1;
    }
    printf(
            "Usage: %s [Options]\n"
            "\n"
            "Options:\n"
#ifdef XQC_ENABLE_WEBTRANSPORT
            "   -W    Enable WebTransport draft-16/07 echo at /wt.\n"
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
            "   -v    Maximum WebTransport interop draft: 7 or 16 (default).\n"
            "   -K    TLS private key file.\n"
            "   -T    TLS certificate file.\n"
#endif
#endif
            "   -p    Server port.\n"
            "   -c    Congestion Control Algorithm. r:reno b:bbr c:cubic P:copa \n"
            "   -C    Pacing on.\n"
            "   -l    Log level. e:error d:debug.\n"
            "   -L    xquic log directory.\n"
            "   -6    IPv6\n"
            "   -k    Key output file path\n"
            "   -r    retry\n"
            "   -d    do not read responses from files\n"
            "   -i    use interop mode\n"
            "   -M    enable MPQUIC.\n"
            "   -P    enable MPQUIC to return ACK_MPs on any paths.\n"
            "   -s    multipath scheduler (interop, minrtt, backup), default: interop\n"
            "   -R    Reinjection (1,2,4) \n"
            "   -u    Keyupdate packet threshold\n"
            "   -F    MTU size (default: 1200)\n"
        "   -X    Preferred address to offer and listen on, a.b.c.d:port\n"
        "         or [x:y::z]:port; one per family (RFC 9000 9.6)\n",
        prog);
}


void
xqc_demo_svr_init_0rtt(xqc_demo_svr_args_t *args)
{
    /* read session ticket key */
    int ret = xqc_demo_read_file_data(args->quic_cfg.stk,
            SESSION_TICKET_KEY_BUF_LEN, SESSION_TICKET_KEY_FILE);
    args->quic_cfg.stk_len = ret > 0 ? ret : 0;
}


void
xqc_demo_svr_init_args(xqc_demo_svr_args_t *args)
{
    memset(args, 0, sizeof(xqc_demo_svr_args_t));

    /* net cfg */
    strncpy(args->net_cfg.ip, DEFAULT_IP, sizeof(args->net_cfg.ip) - 1);
    args->net_cfg.port = DEFAULT_PORT;

    /* quic cfg */
    xqc_demo_svr_init_0rtt(args);
    strncpy(args->quic_cfg.cipher_suit, XQC_TLS_CIPHERS, CIPHER_SUIT_LEN - 1);
    strncpy(args->quic_cfg.groups, XQC_TLS_GROUPS, TLS_GROUPS_LEN - 1);

    /* env cfg */
    args->env_cfg.log_level = XQC_LOG_DEBUG;
    strncpy(args->env_cfg.log_path, LOG_PATH, TLS_GROUPS_LEN - 1);
    strncpy(args->env_cfg.source_file_dir, SOURCE_DIR, RESOURCE_LEN - 1);
    strncpy(args->env_cfg.key_out_path, KEY_PATH, PATH_LEN - 1);
    strncpy(args->env_cfg.priv_key_path, PRIV_KEY_PATH, PATH_LEN - 1);
    strncpy(args->env_cfg.cert_pem_path, CERT_PEM_PATH, PATH_LEN - 1);

    args->quic_cfg.keyupdate_pkt_threshold = UINT64_MAX;
    args->quic_cfg.least_available_cid_count = 1;
    args->quic_cfg.max_pkt_sz = 1200;
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    args->quic_cfg.wt_draft_version = 16;
#endif
}

/*
 * -X: a preferred address a.b.c.d:port or [x:y::z]:port, of a family not
 * given yet
 */
static int
xqc_demo_svr_parse_preferred_addr(const char                     *arg,
                                  xqc_server_preferred_address_t *pa)
{
    char        host[INET6_ADDRSTRLEN];
    const char *port = strrchr(arg, ':');
    size_t      len;
    int         port_num;

    if (port == NULL || port == arg) {
        return -1;
    }

    len = port - arg;
    if (arg[0] == '[' && port[-1] == ']') {
        arg++;
        len -= 2;
    }

    port_num = atoi(port + 1);
    if (len >= sizeof(host) || port_num <= 0 || port_num > 65535) {
        return -1;
    }
    memcpy(host, arg, len);
    host[len] = '\0';

    if (pa->ipv4.sin_family == 0
        && inet_pton(AF_INET, host, &pa->ipv4.sin_addr) == 1)
    {
        pa->ipv4.sin_family = AF_INET;
        pa->ipv4.sin_port = htons(port_num);
        return 0;
    }

    if (pa->ipv6.sin6_family == 0
        && inet_pton(AF_INET6, host, &pa->ipv6.sin6_addr) == 1)
    {
        pa->ipv6.sin6_family = AF_INET6;
        pa->ipv6.sin6_port = htons(port_num);
        return 0;
    }

    return -1;
}

void
xqc_demo_svr_parse_args(int argc, char *argv[], xqc_demo_svr_args_t *args)
{
    int ch = 0;
    while ((ch = getopt(argc, argv, "p:c:CD:l:L:6k:rdMiPs:R:u:a:F:f:"
#ifdef XQC_ENABLE_WEBTRANSPORT
                        "W"
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
                        "v:K:T:"
#endif
#endif
                        "X:"))
           != -1)
    {
        switch (ch) {
#ifdef XQC_ENABLE_WEBTRANSPORT
        case 'W':
            args->quic_cfg.webtransport = 1;
            break;
#endif

#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
        case 'v':
            if (strcmp(optarg, "7") && strcmp(optarg, "16")) {
                fprintf(stderr, "WebTransport draft must be 7 or 16\n");
                exit(1);
            }
            args->quic_cfg.wt_draft_version = atoi(optarg);
            break;

        case 'K':
            snprintf(args->env_cfg.priv_key_path,
                     sizeof(args->env_cfg.priv_key_path), "%s", optarg);
            break;

        case 'T':
            snprintf(args->env_cfg.cert_pem_path,
                     sizeof(args->env_cfg.cert_pem_path), "%s", optarg);
            break;

#endif

        /* listen port */
        case 'p':
            printf("option port :%s\n", optarg);
            args->net_cfg.port = atoi(optarg);
            break;

        /* congestion control */
        case 'c':
            printf("option cong_ctl :%s\n", optarg);
            /* r:reno b:bbr c:cubic P:copa */
            switch (*optarg) {
            case 'b':
                args->net_cfg.cc = CC_TYPE_BBR;
                break;
            case 'c':
                args->net_cfg.cc = CC_TYPE_CUBIC;
                break;
            case 'r':
                args->net_cfg.cc = CC_TYPE_RENO;
                break;
            case 'P':
                args->net_cfg.cc = CC_TYPE_COPA;
                break;
            default:
                break;
            }
            break;

        /* pacing */
        case 'C':
            printf("option pacing :%s\n", "on");
            args->net_cfg.pacing = 1;
            break;

        /* server resource dir */
        case 'D':
            printf("option read dir :%s\n", optarg);
            strncpy(args->env_cfg.source_file_dir, optarg, RESOURCE_LEN - 1);
            break;

        /* log level */
        case 'l':
            printf("option log level :%s\n", optarg);
            args->env_cfg.log_level = optarg[0];
            break;

        /* log path */
        case 'L': /* log directory */
            printf("option log directory :%s\n", optarg);
            snprintf(args->env_cfg.log_path, sizeof(args->env_cfg.log_path), "%s", optarg);
            break;

        /* ipv6 */
        case '6': //IPv6
            printf("option IPv6 :%s\n", "on");
            args->net_cfg.ipv6 = 1;
            break;

        /* key out path */
        case 'k': /* key out path */
            printf("option key output file: %s\n", optarg);
            args->env_cfg.key_output_flag = 1;
            strncpy(args->env_cfg.key_out_path, optarg, sizeof(args->env_cfg.key_out_path) - 1);
            break;

        /* retry */
        case 'r':
            printf("option validate addr with retry packet\n");
            args->quic_cfg.retry_on = 1;
            break;

        case 'd':
            printf("option dummpy mode on\n");
            args->quic_cfg.dummy_mode = 1;
            break;

        case 'i':
            printf("set interop mode\n");
            args->quic_cfg.is_interop_mode = 1;
            break;

        case 'M':
            printf("option multipath enabled\n");
            args->quic_cfg.multipath = 1;
            break;

        case 'P':
            printf("option ACK_MP on any path enabled\n");
            args->quic_cfg.mp_ack_on_any_path = 1;
            break;

        case 's':
            printf("option scheduler: %s\n", optarg);
            strncpy(args->quic_cfg.mp_sched, optarg, 31);
            args->quic_cfg.mp_sched[31] = '\0';
            break;

        case 'R':
            printf("option reinjection: %s\n", optarg);
            args->quic_cfg.reinjection = atoi(optarg);
            break;

        case 'u': /* key update packet threshold */
            printf("key update packet threshold: %s\n", optarg);
            args->quic_cfg.keyupdate_pkt_threshold = atoi(optarg);
            break;

        case 'a': /* key update packet threshold */
            printf("least Available cid counts: %s\n", optarg);
            args->quic_cfg.least_available_cid_count = atoi(optarg);
            break;

        case 'F':
            printf("MTU size: %s\n", optarg);
            args->quic_cfg.max_pkt_sz = atoi(optarg);
            break;

        case 'f':
            printf("option init_max_path_id: %s\n", optarg);
            args->quic_cfg.max_initial_paths = atoi(optarg);
            break;

        case 'X':
            printf("preferred address: %s\n", optarg);
            if (xqc_demo_svr_parse_preferred_addr(optarg,
                                                  &args->net_cfg.preferred_addr)
                != 0)
            {
                printf("invalid preferred address: %s\n", optarg);
                exit(1);
            }
            break;

        default:
            printf("other option :%c\n", ch);
            xqc_demo_svr_usage(argc, argv);
            exit(0);
        }
    }
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    if (xqc_demo_wt_app_policy->require_webtransport
        && !args->quic_cfg.webtransport)
    {
        fprintf(stderr, "This WebTransport application requires -W\n");
        exit(1);
    }
#endif
}

int
xqc_demo_svr_retry_packet_condition_check(xqc_engine_t *engine, xqc_connection_t *conn,
    const xqc_cid_t *cid, void *user_data)
{
    if (svr_ctx.args && svr_ctx.args->quic_cfg.retry_on) {
        return XQC_TRUE;
    }
    return XQC_FALSE;
}

void
xqc_demo_svr_init_callback(xqc_engine_callback_t *cb, xqc_transport_callbacks_t *transport_cbs,
    xqc_demo_svr_args_t* args)
{
    static xqc_engine_callback_t callback = {
        .set_event_timer = xqc_demo_svr_set_event_timer,
        .log_callbacks = {
            .xqc_log_write_err = xqc_demo_svr_write_log_file,
            .xqc_log_write_stat = xqc_demo_svr_write_log_file,
            .xqc_qlog_event_write = xqc_demo_svr_write_qlog_file
        },
        .keylog_cb = xqc_demo_svr_keylog_cb,
    };


    static xqc_transport_callbacks_t tcb = {
        .server_accept = xqc_demo_svr_accept,
        .write_socket = xqc_demo_svr_write_socket,
        .write_socket_ex = xqc_demo_svr_write_socket_ex,
        .conn_update_cid_notify = xqc_demo_svr_conn_update_cid_notify,
        .conn_send_packet_before_accept = xqc_demo_svr_write_socket,
        .conn_retry_packet_condition_check = xqc_demo_svr_retry_packet_condition_check,
    };

    *cb = callback;
    *transport_cbs = tcb;
}

/* init server ctx */
void
xqc_demo_svr_init_ctx(xqc_demo_svr_ctx_t *ctx, xqc_demo_svr_args_t *args)
{
    memset(ctx, 0, sizeof(xqc_demo_svr_ctx_t));
    ctx->current_fd = -1;
    ctx->pa_fd[0] = -1;
    ctx->pa_fd[1] = -1;
    ctx->args = args;
    xqc_demo_svr_open_log_file(ctx);
    xqc_demo_svr_open_keylog_file(ctx);
}

/* init ssl config */
void
xqc_demo_svr_init_ssl_config(xqc_engine_ssl_config_t *cfg, xqc_demo_svr_args_t *args)
{
    cfg->private_key_file = args->env_cfg.priv_key_path;
    cfg->cert_file = args->env_cfg.cert_pem_path;
    cfg->ciphers = args->quic_cfg.cipher_suit;
    cfg->groups = args->quic_cfg.groups;

    if (args->quic_cfg.stk_len <= 0) {
        cfg->session_ticket_key_data = NULL;
        cfg->session_ticket_key_len = 0;

    } else {
        cfg->session_ticket_key_data = args->quic_cfg.stk;
        cfg->session_ticket_key_len = args->quic_cfg.stk_len;
    }
}

void
xqc_demo_svr_init_conn_settings(xqc_engine_t *engine, xqc_demo_svr_args_t *args)
{
    xqc_cong_ctrl_callback_t ccc = {0};
    switch (args->net_cfg.cc) {
    case CC_TYPE_BBR:
        ccc = xqc_bbr_cb;
        break;
    case CC_TYPE_CUBIC:
        ccc = xqc_cubic_cb;
        break;
#ifdef XQC_ENABLE_COPA
    case CC_TYPE_COPA:
        ccc = xqc_copa_cb;
        break;
#endif
#ifdef XQC_ENABLE_RENO
    case CC_TYPE_RENO:
        ccc = xqc_reno_cb;
        break;
#endif
    default:
        break;
    }

    xqc_scheduler_callback_t sched = {0};
    if (strncmp(args->quic_cfg.mp_sched, "minrtt", strlen("minrtt")) == 0) {
        sched = xqc_minrtt_scheduler_cb;

    } if (strncmp(args->quic_cfg.mp_sched, "backup", strlen("backup")) == 0) {
        sched = xqc_backup_scheduler_cb;

    } else {
#ifdef XQC_ENABLE_MP_INTEROP
        sched = xqc_interop_scheduler_cb;
#endif
    }

    /* init connection settings */
    xqc_conn_settings_t conn_settings = {
        .pacing_on  =   args->net_cfg.pacing,
        .cong_ctrl_callback = ccc,
        .cc_params = {
            .customize_on = 1,
            .init_cwnd = 32,
            .bbr_enable_lt_bw = 1,
        },
        .spurious_loss_detect_on = 1,
        .preferred_address = args->net_cfg.preferred_addr,
        .init_idle_time_out = 60000,
        .enable_multipath = args->quic_cfg.multipath,
        .init_max_path_id = args->quic_cfg.max_initial_paths,
        .mp_ack_on_any_path = args->quic_cfg.mp_ack_on_any_path,
        .scheduler_callback = sched,
        .reinj_ctl_callback = xqc_deadline_reinj_ctl_cb,
        .mp_enable_reinjection = args->quic_cfg.reinjection,
        .standby_path_probe_timeout = 1000,
        .keyupdate_pkt_threshold = args->quic_cfg.keyupdate_pkt_threshold,
        .least_available_cid_count = args->quic_cfg.least_available_cid_count,
        .is_interop_mode = args->quic_cfg.is_interop_mode,
        .max_pkt_out_size = args->quic_cfg.max_pkt_sz,
        .adaptive_ack_frequency = 1,
    };

    xqc_server_set_conn_settings(engine, &conn_settings);
}


int
xqc_demo_svr_init_alpn_ctx(xqc_demo_svr_ctx_t *ctx)
{
    int ret = 0;

    xqc_hq_callbacks_t hq_cbs = {
        .hqc_cbs = {
            .conn_create_notify = xqc_demo_svr_hq_conn_create_notify,
            .conn_close_notify = xqc_demo_svr_hq_conn_close_notify,
        },
        .hqr_cbs = {
            .req_create_notify = xqc_demo_svr_hq_req_create_notify,
            .req_close_notify = xqc_demo_svr_hq_req_close_notify,
            .req_read_notify = xqc_demo_svr_hq_req_read_notify,
            .req_write_notify = xqc_demo_svr_hq_req_write_notify,
        }
    };

    /* init hq context */
    ret = xqc_hq_ctx_init(ctx->engine, &hq_cbs);
    if (ret != XQC_OK) {
        printf("init hq context error, ret: %d\n", ret);
        return ret;
    }

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs = {
            .h3_conn_create_notify = xqc_demo_svr_h3_conn_create_notify,
            .h3_conn_close_notify = xqc_demo_svr_h3_conn_close_notify,
            .h3_conn_handshake_finished = xqc_demo_svr_h3_conn_handshake_finished,
        },
        .h3r_cbs = {
            .h3_request_create_notify = xqc_demo_svr_h3_request_create_notify,
            .h3_request_close_notify = xqc_demo_svr_h3_request_close_notify,
            .h3_request_read_notify = xqc_demo_svr_h3_request_read_notify,
            .h3_request_write_notify = xqc_demo_svr_h3_request_write_notify,
        }
    };

    /* init http3 context */
    ret = xqc_h3_ctx_init(ctx->engine, &h3_cbs);
    if (ret != XQC_OK) {
        printf("init h3 context error, ret: %d\n", ret);
        return ret;
    }

#ifdef XQC_ENABLE_WEBTRANSPORT
    if (ctx->args->quic_cfg.webtransport) {
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
        if (xqc_demo_wt_app_is_interop()) {
            return xqc_wt_interop_server_init(ctx->engine,
                ctx->args->quic_cfg.wt_draft_version,
                xqc_demo_svr_wt_schedule, ctx);
        }
#endif
        return xqc_wt_echo_server_init(ctx->engine,
                                       xqc_demo_svr_wt_schedule, ctx);
    }
#endif

    return ret;
}


/* init xquic server engine */
int
xqc_demo_svr_init_xquic_engine(xqc_demo_svr_ctx_t *ctx, xqc_demo_svr_args_t *args)
{
    /* init engine ssl config */
    xqc_engine_ssl_config_t cfg = {0};
    xqc_demo_svr_init_ssl_config(&cfg, args);

    /* init engine callbacks */
    xqc_engine_callback_t callback;
    xqc_transport_callbacks_t transport_cbs;
    xqc_demo_svr_init_callback(&callback, &transport_cbs, args);

    /* init engine config */
    xqc_config_t config;
    if (xqc_engine_get_default_config(&config, XQC_ENGINE_CLIENT) < 0) {
        return XQC_ERROR;
    }

    config.cid_len = 12;
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    if (xqc_demo_wt_app_is_interop()) {
        config.manually_triggered_send = 1;
    }
#endif

    switch (args->env_cfg.log_level) {
    case 'd':
        config.cfg_log_level = XQC_LOG_DEBUG;
        break;
    case 'i':
        config.cfg_log_level = XQC_LOG_INFO;
        break;
    case 'w':
        config.cfg_log_level = XQC_LOG_WARN;
        break;
    case 'e':
        config.cfg_log_level = XQC_LOG_ERROR;
        break;
    default:
        config.cfg_log_level = XQC_LOG_DEBUG;
        break;
    }

    /* create server engine */
    ctx->engine = xqc_engine_create(XQC_ENGINE_SERVER, &config, &cfg,
                                    &callback, &transport_cbs, ctx);
    if (ctx->engine == NULL) {
        printf("xqc_engine_create error\n");
        return -1;
    }

    /* init server connection settings */
    xqc_demo_svr_init_conn_settings(ctx->engine, args);

    if (xqc_demo_svr_init_alpn_ctx(ctx) < 0) {
        printf("init alpn ctx error!");
        return -1;
    }

    return 0;
}


#if 0
void stop(int signo)
{
    event_base_loopbreak(eb);
    xqc_engine_destroy(ctx.engine);
    fflush(stdout);
    exit(0);
}
#endif


void
xqc_demo_svr_free_ctx(xqc_demo_svr_ctx_t *ctx)
{
    xqc_demo_svr_close_keylog_file(ctx);
    xqc_demo_svr_close_log_file(ctx);

    if (ctx->args) {
        free(ctx->args);
        ctx->args = NULL;
    }

    free(ctx);
}


void
th3_demo_proxy_sig_hndlr(int signo)
{
    if (signo == SIGTERM) {
        xqc_demo_svr_ctx_t *ctx = &svr_ctx;
        event_base_loopbreak(ctx->eb);
    }
}


int
main(int argc, char *argv[])
{
#ifdef XQC_ENABLE_MOQT_DEMO
    if (argc > 1 && (!strcmp(argv[1], "--moqt")
                    || !strcmp(argv[1], "--moqt-relay")))
    {
        return xqc_demo_moqt_main(argc - 1, argv + 1);
    }
#endif
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* init env if necessary */
    xqc_platform_init_env();

#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    if (xqc_demo_wt_app_select(1) != 0) {
        fprintf(stderr, "Unsupported WebTransport server case\n");
        return 127;
    }
#endif

    signal(SIGTERM, th3_demo_proxy_sig_hndlr);

    /* get input server args */
    xqc_demo_svr_args_t *args = calloc(1, sizeof(xqc_demo_svr_args_t));
    xqc_demo_svr_init_args(args);
    xqc_demo_svr_parse_args(argc, argv, args);

    /* init server ctx */
    xqc_demo_svr_ctx_t *ctx = &svr_ctx;
    xqc_demo_svr_init_ctx(ctx, args);

    /* engine event */
    struct event_base *eb = event_base_new();
    ctx->ev_engine = event_new(eb, -1, 0, xqc_demo_svr_engine_callback, ctx);
    ctx->eb = eb;
#ifdef XQC_ENABLE_WEBTRANSPORT_INTEROP
    if (xqc_demo_wt_app_is_interop()) {
        ctx->ev_wt_datagram = event_new(eb, -1, 0,
            xqc_demo_svr_wt_datagram_callback, ctx);
        if (!ctx->ev_wt_datagram) {
            return 1;
        }
    }
#endif


    if (xqc_demo_svr_init_xquic_engine(ctx, args) < 0) {
        return -1;
    }

    /* init socket */
    int ret = xqc_demo_svr_create_socket(ctx, &args->net_cfg);
    if (ret < 0) {
        printf("xqc_create_socket error\n");
        return 0;
    }

    /* socket event */
    ctx->ev_socket = event_new(eb, ctx->fd, EV_READ | EV_PERSIST,
        xqc_demo_svr_socket_event_callback, ctx);
    event_add(ctx->ev_socket, NULL);

    /* socket event */
    ctx->ev_socket6 = event_new(eb, ctx->fd6, EV_READ | EV_PERSIST,
        xqc_demo_svr_socket_event_callback, ctx);
    event_add(ctx->ev_socket6, NULL);

    if (xqc_demo_svr_create_pa_sockets(ctx, eb) < 0) {
        printf("preferred address socket error\n");
        return 0;
    }

    event_base_dispatch(eb);

    xqc_engine_destroy(ctx->engine);
    // xqc_demo_svr_free_ctx(ctx);

    return 0;
}
