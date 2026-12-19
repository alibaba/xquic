/*
 * A client of the shared library, linked with nothing else. It creates an
 * HTTP/3 client engine and, when the compiler sees XQC_COMPAT_DUPLICATE,
 * calls xqc_h3_engine_set_qpack_compat_duplicate(), so it fails to link when
 * libxquic does not export a function that the headers declare. Where libxquic
 * is linked with scripts/xquic.lds (ELF), it also checks that a function the
 * script does not list stays private.
 */

#include <stdio.h>
#include <string.h>
#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#ifdef __ELF__
#include <dlfcn.h>
#endif

int
main(void)
{
    xqc_engine_t             *engine;
    xqc_engine_ssl_config_t   ssl_config;
    xqc_engine_callback_t     engine_callbacks;
    xqc_transport_callbacks_t transport_callbacks;
    xqc_h3_callbacks_t        h3_callbacks;

#ifdef __ELF__
    void *program;

    program = dlopen(NULL, RTLD_NOW);
    if (program == NULL) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }

    if (dlsym(program, "xqc_conn_create") != NULL) {
        fprintf(stderr, "libxquic exports xqc_conn_create\n");
        dlclose(program);
        return 1;
    }

    dlclose(program);
#endif

    memset(&ssl_config, 0, sizeof(ssl_config));
    ssl_config.ciphers = XQC_TLS_CIPHERS;
    ssl_config.groups = XQC_TLS_GROUPS;
    memset(&engine_callbacks, 0, sizeof(engine_callbacks));
    memset(&transport_callbacks, 0, sizeof(transport_callbacks));
    memset(&h3_callbacks, 0, sizeof(h3_callbacks));

    engine = xqc_engine_create(XQC_ENGINE_CLIENT, NULL, &ssl_config,
                               &engine_callbacks, &transport_callbacks, NULL);
    if (engine == NULL) {
        fprintf(stderr, "xqc_engine_create failed\n");
        return 1;
    }

    if (xqc_h3_ctx_init(engine, &h3_callbacks) != XQC_OK) {
        fprintf(stderr, "xqc_h3_ctx_init failed\n");
        xqc_engine_destroy(engine);
        return 1;
    }

#ifdef XQC_COMPAT_DUPLICATE
    xqc_h3_engine_set_qpack_compat_duplicate(engine, XQC_TRUE);
#endif

    xqc_h3_ctx_destroy(engine);
    xqc_engine_destroy(engine);
    return 0;
}
