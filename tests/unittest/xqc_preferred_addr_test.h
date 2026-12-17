/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_PREFERRED_ADDR_TEST_H
#define XQC_PREFERRED_ADDR_TEST_H

/* a client's migration to the server's preferred address, RFC 9000 9.6 */
void xqc_test_preferred_addr_store(void);
void xqc_test_preferred_addr_ipv6(void);
void xqc_test_preferred_addr_none_usable(void);
void xqc_test_preferred_addr_cid_in_use(void);
void xqc_test_preferred_addr_migrate(void);
void xqc_test_preferred_addr_migrate_new_ip(void);
void xqc_test_preferred_addr_wrong_response(void);
void xqc_test_preferred_addr_timeout(void);
void xqc_test_preferred_addr_wait_for_cid(void);
void xqc_test_preferred_addr_disabled(void);
void xqc_test_preferred_addr_challenge_path(void);
void xqc_test_preferred_addr_response_and_challenge(void);
void xqc_test_preferred_addr_transport_params(void);

/* a server's move to its preferred address, RFC 9000 9.6.2 */
void xqc_test_server_preferred_addr_offer(void);
void xqc_test_server_preferred_addr_not_offered(void);
void xqc_test_server_preferred_addr_migrate(void);
void xqc_test_server_preferred_addr_order(void);
void xqc_test_server_preferred_addr_no_cid(void);
void xqc_test_server_preferred_addr_give_up(void);
void xqc_test_server_preferred_addr_new_client_addr(void);
void xqc_test_server_preferred_addr_restart(void);
void xqc_test_server_preferred_addr_spoofed(void);
void xqc_test_server_preferred_addr_padding(void);
void xqc_test_server_preferred_addr_multipath(void);
void xqc_test_server_preferred_addr_give_up_idle(void);
void xqc_test_server_preferred_addr_validated_idle(void);
void xqc_test_server_preferred_addr_closing_idle(void);

#endif /* XQC_PREFERRED_ADDR_TEST_H */
