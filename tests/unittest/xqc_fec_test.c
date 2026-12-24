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

/*
 * Copy a REPAIR frame with a one-byte Repair Key, for the repair symbol
 * symbol_idx of block 0, into a heap buffer that ends with the frame: its
 * Repair Symbol Size is symbol_size and symbol_len bytes follow.
 */
static size_t
xqc_test_repair_frame(unsigned char **buf, uint64_t symbol_idx,
                      uint64_t symbol_size, size_t symbol_len)
{
    unsigned char  frame[64];
    unsigned char *p = frame;
    size_t         len;

    p = xqc_put_varint(p, 0xfec6);      /* REPAIR */
    p = xqc_put_varint(p, 0);           /* flow ID */
    p = xqc_put_varint(p, 0);           /* block ID */
    p = xqc_put_varint(p, symbol_idx);  /* repair payload ID */
    p = xqc_put_varint(p, 1);           /* Repair Key Size */
    *p++ = 0x01;                        /* Repair Key */
    p = xqc_put_varint(p, symbol_size); /* Repair Symbol Size */
    memset(p, 0x5a, symbol_len);        /* Repair Symbol */
    p += symbol_len;

    len = p - frame;
    *buf = xqc_malloc(len);
    CU_ASSERT_PTR_NOT_NULL_FATAL(*buf);
    memcpy(*buf, frame, len);
    return len;
}

void
xqc_test_fec_repair_frame_past_packet(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   packet_in;
    unsigned char    *buf;
    size_t            len;

    conn = test_engine_connect_fec();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->fec_ctl);

    /* a Repair Symbol that fits in the packet is taken */
    len = xqc_test_repair_frame(&buf, 0, 4, 4);
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = buf;
    packet_in.last = buf + len;
    CU_ASSERT_EQUAL(xqc_process_repair_frame(conn, &packet_in), XQC_OK);
    CU_ASSERT(packet_in.pos == buf + len);
    CU_ASSERT_EQUAL(conn->fec_ctl->fec_rpr_syb_num, 1);
    xqc_free(buf);

    /* a Repair Symbol Size past the end of the packet is a frame error */
    len = xqc_test_repair_frame(&buf, 1, 64, 4);
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = buf;
    packet_in.last = buf + len;
    CU_ASSERT_EQUAL(xqc_process_repair_frame(conn, &packet_in),
                    -XQC_EILLEGAL_FRAME);
    CU_ASSERT(packet_in.pos == buf);
    CU_ASSERT_EQUAL(conn->fec_ctl->fec_rpr_syb_num, 1);
    xqc_free(buf);

    xqc_engine_destroy(conn->engine);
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
