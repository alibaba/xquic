/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include "xqc_fec_test.h"
#include "xqc_fec_scheme_test.h"
#include "include/xquic/xquic.h"
#include "src/transport/xqc_fec.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/fec_schemes/xqc_reed_solomon.h"
#include "src/transport/xqc_frame.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "xqc_common_test.h"

xqc_fec_schemes_e fec_schemes[XQC_FEC_MAX_SCHEME_NUM] = {0, XQC_XOR_CODE, XQC_REED_SOLOMON_CODE, XQC_PACKET_MASK_CODE};

void
xqc_test_fec_scheme_setter()
{
    xqc_int_t ret, encoder_scheme_len;
    xqc_fec_schemes_e encoder_schemes[XQC_FEC_MAX_SCHEME_NUM];

    ret = xqc_set_fec_schemes(fec_schemes, 4, encoder_schemes, &encoder_scheme_len);
    CU_ASSERT(ret == XQC_OK && encoder_scheme_len == 3);
}

void
xqc_test_fec_negotiation()
{
    xqc_int_t ret;
    xqc_connection_t *conn = test_engine_connect_fec();
    xqc_connection_t *conn_server = test_engine_connect_fec_server();
    xqc_transport_params_t params;    
    xqc_trans_settings_t *ls = &conn->local_settings;

    params.fec_version = XQC_ERR_FEC_VERSION;
    ret = xqc_negotiate_fec_schemes(conn, params);
    CU_ASSERT(ret == -XQC_EFEC_NOT_SUPPORT_FEC);

    params.fec_version = XQC_FEC_02;
    params.enable_encode_fec = 1;
    params.enable_decode_fec = 1;
    ls->enable_encode_fec = 1;
    ls->enable_decode_fec = 1;

    params.fec_encoder_schemes_num = 2;
    params.fec_decoder_schemes_num = 2;
    ret = xqc_negotiate_fec_schemes(conn, params);
    CU_ASSERT(ret == -XQC_EFEC_NOT_SUPPORT_FEC);

    xqc_engine_destroy(conn->engine);

    params.fec_encoder_schemes[0] = 20;
    params.fec_decoder_schemes[0] = 20;
    params.fec_encoder_schemes_num = 1;
    params.fec_decoder_schemes_num = 1;

    /* conn was destroyed with its engine above: set the server's */
    ls = &conn_server->local_settings;
    ls->fec_encoder_schemes[0] = 8;
    ls->fec_decoder_schemes[0] = 8;
    ls->fec_encoder_schemes_num = 1;
    ls->fec_decoder_schemes_num = 1;
    ret = xqc_negotiate_fec_schemes(conn_server, params);
    CU_ASSERT(ret == -XQC_EFEC_NOT_SUPPORT_FEC);

    xqc_engine_destroy(conn_server->engine);
}


void
xqc_test_write_repair_packet()
{
    uint8_t bm_mode;
    xqc_int_t ret;
    xqc_list_head_t *prev = NULL;
    xqc_connection_t *conn = test_engine_connect_fec();

    bm_mode = 0;

    ret = xqc_write_repair_packets(conn, 0, prev, 0, bm_mode);
    CU_ASSERT(ret == XQC_OK);

    conn->conn_settings.fec_params.fec_max_symbol_num_per_block = 4;
    conn->conn_settings.fec_params.fec_code_rate = 1;
    conn->fec_ctl->fec_send_symbol_num[0] = 3;
    ret = xqc_write_repair_packets(conn, 0, prev, 1, bm_mode);
    CU_ASSERT(ret == -XQC_EFEC_SCHEME_ERROR);

    /** test repair packets number larger than maximun repair number */
    conn->fec_ctl->fec_send_required_repair_num[bm_mode] = XQC_REPAIR_LEN + 1;
    ret = xqc_send_repair_packets(conn, XQC_PACKET_MASK_CODE, prev, bm_mode);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    /** test repair packets number larger than source symbol number */
    conn->fec_ctl->fec_send_symbol_num[bm_mode] = 1;
    conn->fec_ctl->fec_send_required_repair_num[bm_mode] = conn->fec_ctl->fec_send_symbol_num[bm_mode] + 1;
    ret = xqc_send_repair_packets(conn, XQC_PACKET_MASK_CODE, prev, bm_mode);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    /** test invalid scheme */
    conn->fec_ctl->fec_send_symbol_num[bm_mode] = 4;
    conn->fec_ctl->fec_send_required_repair_num[bm_mode] = 1;
    ret = xqc_send_repair_packets(conn, 0, prev, bm_mode);
    CU_ASSERT(ret == -XQC_EFEC_SCHEME_ERROR);


    xqc_engine_destroy(conn->engine);
}

void
xqc_test_gen_fec_frames()
{
    xqc_int_t ret, padding_len, limit;
    xqc_connection_t *conn = test_engine_connect_fec();
    xqc_packet_out_t* packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    packet_out->po_used_size = 1000;
    padding_len = 500;
    limit = 1200;
    ret = xqc_gen_padding_frame_with_len(conn, packet_out, padding_len, limit);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    // invalid po_used_size
    packet_out->po_used_size = XQC_QUIC_MAX_MSS + 1;
    ret = xqc_gen_sid_frame(conn, packet_out);
    CU_ASSERT(ret == -XQC_EPARAM);

    // invalid fec_send_block_num
    conn->fec_ctl->fec_send_block_num[0] = XQC_FEC_MAX_BLOCK_NUM + 1;
    packet_out->po_reserved_size = 12;
    packet_out->po_used_size = 0;
    ret = xqc_gen_sid_frame(conn, packet_out);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    ret = xqc_gen_repair_frame(conn, NULL, 0, 0, 0);
    CU_ASSERT(ret == -XQC_EPARAM);

    conn->conn_settings.fec_params.fec_ele_bit_size = 0;
    ret = xqc_gen_repair_frame(conn, packet_out, 0, 0, 0);
    CU_ASSERT(ret == -XQC_EPARAM);

    xqc_packet_out_destroy(packet_out);
    xqc_engine_destroy(conn->engine);
}

/* A source packet filled up to its reservation must still take its SID
 * frame, for every block number the sender uses: the source payload ID needs
 * an 8-byte varint from block number 2^22 on. */
void
xqc_test_sid_frame_fits_reservation()
{
    xqc_connection_t *conn = test_engine_connect_fec();
    xqc_packet_out_t *packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    uint32_t blocks[] = {0, (1 << 22) - XQC_BLOCK_MODE_LEN, 1 << 22,
                         XQC_FEC_MAX_BLOCK_NUM - XQC_BLOCK_MODE_LEN};

    for (size_t i = 0; i < sizeof(blocks) / sizeof(blocks[0]); i++) {
        conn->fec_ctl->fec_send_block_num[0] = blocks[i];
        conn->fec_ctl->fec_send_symbol_num[0] = 2;
        packet_out->po_frame_types = 0;
        packet_out->po_stream_fec_blk_mode = 0;
        packet_out->po_reserved_size = XQC_FEC_SPACE;
        packet_out->po_used_size = packet_out->po_buf_size - XQC_FEC_SPACE;
        xqc_int_t ret = xqc_gen_sid_frame(conn, packet_out);
        CU_ASSERT(ret > 0 && ret <= XQC_FEC_SPACE);
    }

    xqc_packet_out_destroy(packet_out);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_chk_fec_param()
{
    xqc_int_t ret;
    xqc_connection_t *conn = test_engine_connect_fec();

    /** test invalid repair numbers */
    ret = xqc_check_fec_params(conn, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK, XQC_REPAIR_LEN + 1, XQC_SYMBOL_CACHE_LEN, XQC_MAX_SYMBOL_SIZE);
    CU_ASSERT(ret == -XQC_EFEC_SCHEME_ERROR);

    /** test too low repair number */
    ret = xqc_check_fec_params(conn, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK, 0, XQC_SYMBOL_CACHE_LEN, XQC_MAX_SYMBOL_SIZE);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    /** test invalid src symbol number */
    ret = xqc_check_fec_params(conn, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK + 1, XQC_REPAIR_LEN, XQC_SYMBOL_CACHE_LEN, XQC_MAX_SYMBOL_SIZE);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    /** test invalid symbol window */
    ret = xqc_check_fec_params(conn, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK, XQC_REPAIR_LEN, XQC_SYMBOL_CACHE_LEN + 1, XQC_MAX_SYMBOL_SIZE);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    /** test invalid symbol size */
    ret = xqc_check_fec_params(conn, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK, XQC_REPAIR_LEN, XQC_SYMBOL_CACHE_LEN, XQC_MAX_SYMBOL_SIZE + 1);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_encoder_chk_param()
{
    xqc_int_t ret, rpr_syb_num;
    xqc_connection_t *conn = test_engine_connect_fec();

    ret = xqc_fec_encoder_check_params(conn, 2, XQC_XOR_CODE, XQC_MAX_SYMBOL_SIZE);
    CU_ASSERT(ret == -XQC_EPARAM);
    
    ret = xqc_fec_encoder_check_params(conn, 1, XQC_XOR_CODE, XQC_MAX_SYMBOL_SIZE + 1);
    CU_ASSERT(ret == -XQC_EPARAM);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_process_src_syb()
{
    uint8_t bm_mode;
    xqc_int_t ret;
    xqc_connection_t *conn = test_engine_connect_fec();
    xqc_packet_out_t* packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    
    /** test invalid fec_params */
    bm_mode = 0;
    packet_out->po_stream_fec_blk_mode = bm_mode;
    conn->fec_ctl->fec_send_required_repair_num[bm_mode] = 0;
    ret = xqc_process_fec_protected_packet(conn, packet_out);
    CU_ASSERT(ret == -XQC_EPARAM);

    /** test invalid process of write sid frame */
    conn->fec_ctl->fec_send_block_mode_size[bm_mode] = 4;
    conn->fec_ctl->fec_send_required_repair_num[bm_mode] = 1;
    conn->conn_settings.fec_params.fec_max_window_size = XQC_SYMBOL_CACHE_LEN;
    packet_out->po_used_size = 1100;
    packet_out->po_payload = packet_out->po_buf + 16;
    packet_out->po_flag |= XQC_POF_STREAM_NO_LEN;
    ret = xqc_process_fec_protected_packet(conn, packet_out);
    CU_ASSERT(ret == XQC_OK);

    /**  */
    packet_out->po_flag &= ~XQC_POF_STREAM_NO_LEN;
    conn->fec_ctl->fec_send_block_num[bm_mode] = XQC_FEC_MAX_BLOCK_NUM + 1;
    packet_out->po_reserved_size = 12;
    ret = xqc_process_fec_protected_packet(conn, packet_out);
    CU_ASSERT(ret == -XQC_EFEC_SYMBOL_ERROR);

    xqc_packet_out_destroy(packet_out);
    xqc_engine_destroy(conn->engine);
}

static void
xqc_test_fec_symbol_index_bounds(void)
{
    xqc_int_t ret;
    uint64_t symbol_flag;
    unsigned char source_symbol[1] = {0};
    xqc_connection_t *conn = test_engine_connect_fec();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->remote_settings.fec_max_symbols_num = XQC_FEC_MAX_SYMBOL_NUM_PBLOCK;
    ret = xqc_process_src_symbol(conn, 0, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK - 1,
                                 source_symbol, sizeof(source_symbol));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    symbol_flag = xqc_get_symbol_flag(conn, 0);
    CU_ASSERT_EQUAL(symbol_flag,
                    1ULL << (XQC_FEC_MAX_SYMBOL_NUM_PBLOCK - 1));

    ret = xqc_process_src_symbol(conn, 0, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK,
                                 source_symbol, sizeof(source_symbol));
    CU_ASSERT_EQUAL(ret, -XQC_EFEC_SYMBOL_ERROR);

    conn->conn_settings.fec_params.fec_decoder_scheme = XQC_PACKET_MASK_CODE;
    conn->remote_settings.fec_max_symbols_num = 3;
    ret = xqc_process_src_symbol(conn, 1, XQC_FEC_MAX_SYMBOL_NUM_PBLOCK - 1,
                                 source_symbol, sizeof(source_symbol));
    CU_ASSERT_EQUAL(ret, XQC_OK);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_test_reed_solomon_symbol_index_bound(void)
{
#ifdef XQC_ENABLE_RSC
    xqc_int_t ret;
    unsigned char input[1] = {0};
    unsigned char output[1] = {0};
    unsigned char *outputs[1] = {output};
    unsigned char gm[1][XQC_RSM_COL] = {{0}};

    ret = xqc_rs_code_one_symbol(gm, input, outputs, 1, sizeof(input),
                                 XQC_FEC_MAX_SYMBOL_NUM_PBLOCK - 1);
    CU_ASSERT_EQUAL(ret, XQC_OK);

    ret = xqc_rs_code_one_symbol(gm, input, outputs, 1, sizeof(input),
                                 XQC_FEC_MAX_SYMBOL_NUM_PBLOCK);
    CU_ASSERT_EQUAL(ret, -XQC_EFEC_SCHEME_ERROR);
#endif
}

void
xqc_test_fec()
{
    xqc_test_fec_scheme_setter();
    xqc_test_fec_negotiation();
    xqc_test_write_repair_packet();
    xqc_test_gen_fec_frames();
    xqc_test_sid_frame_fits_reservation();
    xqc_test_chk_fec_param();
    xqc_test_encoder_chk_param();
    xqc_test_process_src_syb();
    xqc_test_fec_symbol_index_bounds();
    xqc_test_reed_solomon_symbol_index_bound();
}

/* the first local scheme the peer supports too */
void
xqc_test_fec_final_scheme(void)
{
    xqc_fec_schemes_e local[] = {XQC_XOR_CODE, XQC_REED_SOLOMON_CODE};
    xqc_fec_schemes_e remote[] = {XQC_REED_SOLOMON_CODE, XQC_XOR_CODE};
    xqc_fec_schemes_e rs_only[] = {XQC_REED_SOLOMON_CODE};
    xqc_int_t local_num = 2;
    xqc_connection_t *conn = test_engine_connect_fec();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_EQUAL(xqc_set_final_scheme(conn, local, &local_num, remote, 2),
                    XQC_XOR_CODE);
    CU_ASSERT_EQUAL(xqc_set_final_scheme(conn, local, &local_num, rs_only, 1),
                    XQC_REED_SOLOMON_CODE);

    xqc_engine_destroy(conn->engine);
}

/* scheme values with no bit in the 32-bit scheme sets match nothing */
void
xqc_test_fec_final_scheme_out_of_range(void)
{
    xqc_fec_schemes_e local[] = {XQC_XOR_CODE};
    xqc_fec_schemes_e remote[] = {31, 32, 63, XQC_XOR_CODE};
    xqc_fec_schemes_e unknown[] = {32, 33, 64};
    xqc_fec_schemes_e local_unknown[] = {33, XQC_XOR_CODE};
    xqc_int_t local_num = 1;
    xqc_int_t local_unknown_num = 2;
    xqc_connection_t *conn = test_engine_connect_fec();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_EQUAL(xqc_set_final_scheme(conn, local, &local_num, remote, 4),
                    XQC_XOR_CODE);
    CU_ASSERT_EQUAL(xqc_set_final_scheme(conn, local, &local_num, unknown, 3),
                    0);
    CU_ASSERT_EQUAL(xqc_set_final_scheme(conn, local_unknown,
                                         &local_unknown_num, remote, 4),
                    XQC_XOR_CODE);

    xqc_engine_destroy(conn->engine);
}

/*
 * FEC block numbers across their restart: the sender numbers the blocks of
 * a mode with 24 bits and starts again from the mode once the number nears
 * XQC_FEC_MAX_BLOCK_NUM (xqc_fec_ctl_init_send_params()), after about 3.4
 * million blocks in the default mode. The receivers below decode XOR blocks
 * of three source symbols.
 */
#ifdef XQC_ENABLE_XOR

#define XQC_TEST_FEC_WRAP_SYMBOLS 3
#define XQC_TEST_FEC_WRAP_SYMBOL_LEN 32
/* the number of the last block of the default mode before the restart */
#define XQC_TEST_FEC_WRAP_LAST (XQC_FEC_MAX_BLOCK_NUM - XQC_BLOCK_MODE_LEN)

static xqc_connection_t *
xqc_test_fec_wrap_receiver(uint64_t window)
{
    xqc_connection_t *conn = test_engine_connect_fec();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->fec_ctl);
    conn->conn_settings.fec_params.fec_decoder_scheme = XQC_XOR_CODE;
    conn->conn_settings.fec_callback = xqc_xor_code_cb;
    conn->conn_settings.fec_params.fec_max_window_size = window;
    conn->remote_settings.fec_max_symbols_num = XQC_TEST_FEC_WRAP_SYMBOLS;
    return conn;
}

/* the sender's next block of the default mode takes this number */
static void
xqc_test_fec_wrap_sender_at(xqc_connection_t *sender, uint32_t block_id)
{
    sender->fec_ctl->fec_send_block_num[XQC_DEFAULT_SIZE_REQ] = block_id;
}

static xqc_connection_t *
xqc_test_fec_wrap_sender(uint32_t next_block_id)
{
    xqc_connection_t *conn = test_engine_connect_fec();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->fec_ctl);
    conn->conn_settings.fec_params.fec_encoder_scheme = XQC_XOR_CODE;
    xqc_test_fec_wrap_sender_at(conn, next_block_id);
    return conn;
}

/* the number that the sender gives its next block, as it ends the last one */
static uint64_t
xqc_test_fec_wrap_next_block(xqc_connection_t *sender)
{
    uint64_t block_id;

    block_id = sender->fec_ctl->fec_send_block_num[XQC_DEFAULT_SIZE_REQ];
    xqc_fec_ctl_init_send_params(sender, XQC_DEFAULT_SIZE_REQ);
    return block_id;
}

/*
 * a protected packet: PADDING as its source symbol, then its SID frame with
 * the given Explicit Source Payload ID; the status of its processing
 */
static xqc_int_t
xqc_test_fec_wrap_sid(xqc_connection_t *conn, uint64_t payload_id)
{
    unsigned char   payload[XQC_TEST_FEC_WRAP_SYMBOL_LEN + 16];
    unsigned char  *p = payload + XQC_TEST_FEC_WRAP_SYMBOL_LEN;
    xqc_packet_in_t packet_in;

    memset(payload, 0, sizeof(payload));
    p = xqc_put_varint(p, 0xfec5);     /* SID */
    p = xqc_put_varint(p, 0);          /* flow ID */
    p = xqc_put_varint(p, payload_id); /* payload ID */

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.decode_payload = payload;
    packet_in.decode_payload_len = p - payload;
    packet_in.pos = payload + XQC_TEST_FEC_WRAP_SYMBOL_LEN;
    packet_in.last = p;
    return xqc_process_sid_frame(conn, &packet_in);
}

static void
xqc_test_fec_wrap_recv_source(xqc_connection_t *conn, uint64_t block_id,
                              uint64_t symbol_idx)
{
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_sid(conn, block_id << 8 | symbol_idx),
                    XQC_OK);
}

/*
 * the REPAIR frame of a block, with a one-byte Repair Key, whose repair symbol
 * is made of the given byte: 0 is the XOR of PADDING source symbols; the
 * status of its processing
 */
static xqc_int_t
xqc_test_fec_wrap_repair(xqc_connection_t *conn, uint64_t block_id,
                         unsigned char key, unsigned char byte)
{
    unsigned char   frame[XQC_TEST_FEC_WRAP_SYMBOL_LEN + 32];
    unsigned char  *p = frame;
    xqc_packet_in_t packet_in;

    p = xqc_put_varint(p, 0xfec6);   /* REPAIR */
    p = xqc_put_varint(p, 0);        /* flow ID */
    p = xqc_put_varint(p, block_id); /* block ID */
    p = xqc_put_varint(p, 0);        /* repair payload ID */
    p = xqc_put_varint(p, 1);        /* Repair Key Size */
    *p++ = key;                      /* Repair Key */
    p = xqc_put_varint(p, XQC_TEST_FEC_WRAP_SYMBOL_LEN);
    memset(p, byte, XQC_TEST_FEC_WRAP_SYMBOL_LEN);
    p += XQC_TEST_FEC_WRAP_SYMBOL_LEN;

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = frame;
    packet_in.last = p;
    return xqc_process_repair_frame(conn, &packet_in);
}

static void
xqc_test_fec_wrap_recv_repair(xqc_connection_t *conn, uint64_t block_id,
                              unsigned char byte)
{
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_repair(conn, block_id, 0x01, byte),
                    XQC_OK);
}

/* a block that arrives whole */
static void
xqc_test_fec_wrap_recv_block(xqc_connection_t *conn, uint64_t block_id)
{
    uint64_t i;

    for (i = 0; i < XQC_TEST_FEC_WRAP_SYMBOLS; i++) {
        xqc_test_fec_wrap_recv_source(conn, block_id, i);
    }
}

/* a block that loses its second source symbol: its other symbols arrive */
static void
xqc_test_fec_wrap_recv_lossy_block(xqc_connection_t *conn, uint64_t block_id)
{
    xqc_test_fec_wrap_recv_source(conn, block_id, 0);
    xqc_test_fec_wrap_recv_source(conn, block_id, 2);
    xqc_test_fec_wrap_recv_repair(conn, block_id, 0);
}

static uint32_t
xqc_test_fec_wrap_recovered(xqc_connection_t *conn)
{
    return xqc_conn_get_stats(conn->engine, &conn->scid_set.user_scid)
        .fec_recover_pkt_cnt;
}

#ifdef XQC_ENABLE_PKM

/* the Repair Key of a packet mask block that covers its three source symbols */
#define XQC_TEST_FEC_WRAP_PM_KEY 0xe0

/* a receiver that decodes with packet masks */
static xqc_connection_t *
xqc_test_fec_wrap_pm_receiver(void)
{
    xqc_connection_t *conn = test_engine_connect_fec();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->fec_ctl);
    conn->conn_settings.fec_params.fec_decoder_scheme = XQC_PACKET_MASK_CODE;
    conn->conn_settings.fec_callback = xqc_packet_mask_code_cb;
    conn->conn_settings.fec_params.fec_max_window_size = XQC_SYMBOL_CACHE_LEN;
    return conn;
}

/* a packet mask block that arrives whole, then its repair symbol */
static void
xqc_test_fec_wrap_recv_pm_block(xqc_connection_t *conn, uint64_t block_id)
{
    xqc_test_fec_wrap_recv_block(conn, block_id);
    CU_ASSERT_EQUAL(
        xqc_test_fec_wrap_repair(conn, block_id, XQC_TEST_FEC_WRAP_PM_KEY, 0),
        XQC_OK);
}

/* a packet mask block that loses its second source symbol */
static void
xqc_test_fec_wrap_recv_pm_lossy_block(xqc_connection_t *conn, uint64_t block_id)
{
    xqc_test_fec_wrap_recv_source(conn, block_id, 0);
    xqc_test_fec_wrap_recv_source(conn, block_id, 2);
    CU_ASSERT_EQUAL(
        xqc_test_fec_wrap_repair(conn, block_id, XQC_TEST_FEC_WRAP_PM_KEY, 0),
        XQC_OK);
}

#endif

#endif

/*
 * The blocks numbered after the restart are new blocks to the receiver: each
 * one that lost a source symbol gets it back from its repair symbol, as the
 * blocks numbered before the restart do.
 */
void
xqc_test_fec_block_number_wrap(void)
{
#ifdef XQC_ENABLE_XOR
    xqc_connection_t *sender = xqc_test_fec_wrap_sender(XQC_TEST_FEC_WRAP_LAST);
    xqc_connection_t *receiver
        = xqc_test_fec_wrap_receiver(XQC_SYMBOL_CACHE_LEN);
    uint64_t last, block_id;
    uint32_t recovered;
    int      i;

    /* the last block before the restart arrives whole */
    last = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_block(receiver, last);
    recovered = xqc_test_fec_wrap_recovered(receiver);

    /* the next three blocks each lose a source symbol */
    for (i = 0; i < 3; i++) {
        block_id = xqc_test_fec_wrap_next_block(sender);
        CU_ASSERT(block_id < last);
        xqc_test_fec_wrap_recv_lossy_block(receiver, block_id);
        CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver),
                        recovered + i + 1);
    }

    xqc_engine_destroy(receiver->engine);
    xqc_engine_destroy(sender->engine);
#endif
}

/*
 * A finished block stays finished across the restart: the symbols of the last
 * block before it and of the first block after it, arriving again after both
 * recovered their lost symbol, recover nothing.
 */
void
xqc_test_fec_block_number_wrap_late_block(void)
{
#ifdef XQC_ENABLE_XOR
    xqc_connection_t *sender = xqc_test_fec_wrap_sender(XQC_TEST_FEC_WRAP_LAST);
    xqc_connection_t *receiver
        = xqc_test_fec_wrap_receiver(XQC_SYMBOL_CACHE_LEN);
    uint64_t last, first;

    last = xqc_test_fec_wrap_next_block(sender);
    first = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_lossy_block(receiver, last);
    xqc_test_fec_wrap_recv_lossy_block(receiver, first);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), 2);

    xqc_test_fec_wrap_recv_lossy_block(receiver, last);
    xqc_test_fec_wrap_recv_lossy_block(receiver, first);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), 2);

    xqc_engine_destroy(receiver->engine);
    xqc_engine_destroy(sender->engine);
#endif
}

/*
 * A full window drops its oldest block first. Across the restart, the oldest
 * block is the one numbered before it, not the one with the lowest number: a
 * block left incomplete before the restart goes, and a block that waits for
 * its repair symbol after the restart keeps its source symbols.
 */
void
xqc_test_fec_block_number_wrap_window(void)
{
#ifdef XQC_ENABLE_XOR
    xqc_connection_t *sender = xqc_test_fec_wrap_sender(XQC_TEST_FEC_WRAP_LAST);
    /* two buffered source symbols; one more than that fills the window */
    xqc_connection_t *receiver = xqc_test_fec_wrap_receiver(2);
    uint64_t          stale, waiting, next;
    uint32_t          recovered;

    /* the last block before the restart loses all but its first symbol */
    stale = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_source(receiver, stale, 0);

    /*
     * the first block after it loses its second symbol and waits for its
     * repair symbol, while the first symbol of the next block fills the window
     */
    waiting = xqc_test_fec_wrap_next_block(sender);
    CU_ASSERT(waiting < stale);
    xqc_test_fec_wrap_recv_source(receiver, waiting, 0);
    xqc_test_fec_wrap_recv_source(receiver, waiting, 2);
    next = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_source(receiver, next, 0);

    recovered = xqc_test_fec_wrap_recovered(receiver);
    xqc_test_fec_wrap_recv_repair(receiver, waiting, 0);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), recovered + 1);

    xqc_engine_destroy(receiver->engine);
    xqc_engine_destroy(sender->engine);
#endif
}

/*
 * A block left incomplete is gone before the sender numbers a block like it
 * again, once it has used all the other numbers: the new block recovers its
 * lost symbol from its own symbols, not with those of the old one.
 */
void
xqc_test_fec_block_number_wrap_stale_block(void)
{
#ifdef XQC_ENABLE_XOR
    xqc_connection_t *sender = xqc_test_fec_wrap_sender(0);
    xqc_connection_t *receiver
        = xqc_test_fec_wrap_receiver(XQC_SYMBOL_CACHE_LEN);
    /* an eighth of the number space, in numbers of the default mode */
    uint32_t eighth = (XQC_FEC_MAX_BLOCK_NUM + 1) / 8 / XQC_BLOCK_MODE_LEN
                      * XQC_BLOCK_MODE_LEN;
    uint64_t block_id, stale;
    uint32_t recovered;
    int      i;

    block_id = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_block(receiver, block_id);

    /*
     * the second block loses two source symbols, more than its repair symbol
     * recovers; that one is made of 0x1f bytes, an unknown frame type, so a
     * symbol recovered with it is no packet
     */
    stale = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_source(receiver, stale, 0);
    xqc_test_fec_wrap_recv_repair(receiver, stale, 0x1f);

    /*
     * the sender goes through all its numbers, and the receiver finishes a
     * block every eighth of them, then the last block before the restart and
     * the first block after it
     */
    for (i = 1; i < 8; i++) {
        xqc_test_fec_wrap_sender_at(sender, i * eighth);
        block_id = xqc_test_fec_wrap_next_block(sender);
        xqc_test_fec_wrap_recv_block(receiver, block_id);
    }
    xqc_test_fec_wrap_sender_at(sender, XQC_TEST_FEC_WRAP_LAST);
    for (i = 0; i < 2; i++) {
        block_id = xqc_test_fec_wrap_next_block(sender);
        xqc_test_fec_wrap_recv_block(receiver, block_id);
    }

    /* the next block is numbered like the incomplete one and loses a symbol */
    block_id = xqc_test_fec_wrap_next_block(sender);
    CU_ASSERT_EQUAL(block_id, stale);
    recovered = xqc_test_fec_wrap_recovered(receiver);
    xqc_test_fec_wrap_recv_lossy_block(receiver, block_id);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), recovered + 1);

    xqc_engine_destroy(receiver->engine);
    xqc_engine_destroy(sender->engine);
#endif
}

/*
 * draft-zheng-quic-fec-extension-01 Section 5.1: the Explicit Source Payload
 * ID holds a 3-byte block number and a 1-byte symbol index, and the receiver
 * orders block numbers in those 24 bits. A SID or a REPAIR frame with a block
 * number beyond them is refused and leaves the receiver as it was: a REPAIR
 * frame numbered 2^32 above a block does not repair it. The largest block
 * number is taken.
 */
void
xqc_test_fec_block_number_out_of_range(void)
{
#ifdef XQC_ENABLE_XOR
    xqc_connection_t *receiver
        = xqc_test_fec_wrap_receiver(XQC_SYMBOL_CACHE_LEN);
    uint64_t  largest = XQC_FEC_MAX_BLOCK_NUM;
    xqc_int_t symbols;
    uint32_t  recovered;

    CU_ASSERT_EQUAL(xqc_test_fec_wrap_sid(receiver, largest << 8), XQC_OK);
    symbols = receiver->fec_ctl->fec_src_syb_num;
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_sid(receiver, (largest + 1) << 8),
                    -XQC_EFEC_SYMBOL_ERROR);
    CU_ASSERT_EQUAL(receiver->fec_ctl->fec_src_syb_num, symbols);

    /* block 3 loses its second source symbol */
    xqc_test_fec_wrap_recv_source(receiver, 3, 0);
    xqc_test_fec_wrap_recv_source(receiver, 3, 2);
    recovered = xqc_test_fec_wrap_recovered(receiver);
    CU_ASSERT_EQUAL(
        xqc_test_fec_wrap_repair(receiver, (1ULL << 32) + 3, 0x01, 0),
        -XQC_EFEC_SYMBOL_ERROR);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), recovered);
    xqc_test_fec_wrap_recv_repair(receiver, 3, 0);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), recovered + 1);

    xqc_engine_destroy(receiver->engine);
#endif
}

/*
 * With packet masks too, the blocks numbered after the restart are new blocks
 * to the receiver: each one that lost a source symbol gets it back from its
 * repair symbol.
 */
void
xqc_test_fec_block_number_wrap_pm(void)
{
#if defined(XQC_ENABLE_XOR) && defined(XQC_ENABLE_PKM)
    xqc_connection_t *sender = xqc_test_fec_wrap_sender(XQC_TEST_FEC_WRAP_LAST);
    xqc_connection_t *receiver = xqc_test_fec_wrap_pm_receiver();
    uint64_t          last, block_id;
    uint32_t          recovered;
    int               i;

    last = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_pm_block(receiver, last);
    recovered = xqc_test_fec_wrap_recovered(receiver);

    for (i = 0; i < 3; i++) {
        block_id = xqc_test_fec_wrap_next_block(sender);
        CU_ASSERT(block_id < last);
        xqc_test_fec_wrap_recv_pm_lossy_block(receiver, block_id);
        CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver),
                        recovered + i + 1);
    }

    xqc_engine_destroy(receiver->engine);
    xqc_engine_destroy(sender->engine);
#endif
}

/*
 * A packet mask block is finished once one of its repair symbols has nothing
 * left to recover or has recovered its symbol. A repair symbol left waiting
 * for the symbols that its block lost is gone before the sender numbers a
 * block like that one again, once it has used all the other numbers: it
 * recovers nothing in the new block, which loses no symbol. Made of PING
 * frames, what it would recover would make a packet.
 */
void
xqc_test_fec_block_number_wrap_pm_stale_repair(void)
{
#if defined(XQC_ENABLE_XOR) && defined(XQC_ENABLE_PKM)
    xqc_connection_t *sender = xqc_test_fec_wrap_sender(0);
    xqc_connection_t *receiver = xqc_test_fec_wrap_pm_receiver();
    /* an eighth of the number space, in numbers of the default mode */
    uint32_t eighth = (XQC_FEC_MAX_BLOCK_NUM + 1) / 8 / XQC_BLOCK_MODE_LEN
                      * XQC_BLOCK_MODE_LEN;
    uint64_t block_id, stale;
    uint32_t recovered;
    int      i;

    block_id = xqc_test_fec_wrap_next_block(sender);
    xqc_test_fec_wrap_recv_pm_block(receiver, block_id);

    /* the second block loses its three source symbols */
    stale = xqc_test_fec_wrap_next_block(sender);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_repair(receiver, stale,
                                             XQC_TEST_FEC_WRAP_PM_KEY, 0x01),
                    XQC_OK);

    /*
     * the sender goes through all its numbers, and the receiver finishes a
     * block every eighth of them, then the last block before the restart and
     * the first block after it
     */
    for (i = 1; i < 8; i++) {
        xqc_test_fec_wrap_sender_at(sender, i * eighth);
        block_id = xqc_test_fec_wrap_next_block(sender);
        xqc_test_fec_wrap_recv_pm_block(receiver, block_id);
    }
    xqc_test_fec_wrap_sender_at(sender, XQC_TEST_FEC_WRAP_LAST);
    for (i = 0; i < 2; i++) {
        block_id = xqc_test_fec_wrap_next_block(sender);
        xqc_test_fec_wrap_recv_pm_block(receiver, block_id);
    }

    block_id = xqc_test_fec_wrap_next_block(sender);
    CU_ASSERT_EQUAL(block_id, stale);
    recovered = xqc_test_fec_wrap_recovered(receiver);
    xqc_test_fec_wrap_recv_block(receiver, block_id);
    CU_ASSERT_EQUAL(xqc_test_fec_wrap_recovered(receiver), recovered);

    xqc_engine_destroy(receiver->engine);
    xqc_engine_destroy(sender->engine);
#endif
}
