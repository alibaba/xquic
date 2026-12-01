#ifndef _XQC_MOQT_CODEC_TEST_H_INCLUDED_
#define _XQC_MOQT_CODEC_TEST_H_INCLUDED_

void xqc_test_moqt_vi64_vectors(void);
void xqc_test_moqt_vi64_bounds(void);
void xqc_test_moqt_vi64_nonminimal(void);
void xqc_test_moqt_frames(void);
void xqc_test_moqt_frame_errors(void);
void xqc_test_moqt_names(void);
void xqc_test_moqt_name_errors(void);
void xqc_test_moqt_kv(void);
void xqc_test_moqt_kv_errors(void);

void xqc_test_moqt_datagram_codec(void);
void xqc_test_moqt_datagram_codec_errors(void);
void xqc_test_moqt_subgroup_codec(void);
void xqc_test_moqt_subgroup_codec_errors(void);
void xqc_test_moqt_fetch_codec(void);
void xqc_test_moqt_fetch_codec_errors(void);
#endif /* _XQC_MOQT_CODEC_TEST_H_INCLUDED_ */
