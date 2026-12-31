/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */
#if (defined _WIN32) || (defined _WIN64)
#define _CRT_RAND_S
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>

#include <include/xquic/xquic_typedef.h>
#include "src/common/xqc_random.h"
#include "src/common/xqc_str.h"
#include "src/common/xqc_log.h"

#if !defined(XQC_SYS_WINDOWS) || defined(XQC_ON_MINGW)
#include <unistd.h>
#endif

#ifdef XQC_HAVE_GETRANDOM
#include <sys/random.h>
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define XQC_RANDOM_BUFFER_SIZE 4096

long xqc_random(void) {
#ifdef XQC_SYS_WINDOWS
    unsigned int  val = 0;
    long result = 0;

    /* rand_s() returns 0 on success */
    if (rand_s(&val) != 0) {
        val = rand();
    }

    result = (long)(val & 0x7FFFFFFF);
    return result;
#else
    long result = random();
    return result;
#endif
}

xqc_random_generator_t * 
xqc_random_generator_create(xqc_log_t *log)
{
    xqc_random_generator_t *rand_gen = xqc_malloc(sizeof(xqc_random_generator_t));
    if (rand_gen == NULL) {
        return NULL;
    }

    xqc_memzero(rand_gen, sizeof(xqc_random_generator_t));
    rand_gen->rand_buf.data = xqc_malloc(XQC_RANDOM_BUFFER_SIZE);
    if (rand_gen->rand_buf.data == NULL) {
        xqc_free(rand_gen);
        return NULL;
    }
    rand_gen->rand_buf_size = XQC_RANDOM_BUFFER_SIZE;
    rand_gen->rand_fd = -1;
    rand_gen->log = log;
#ifdef XQC_SYS_WINDOWS
    rand_gen->hProvider = 0;
    if (!CryptAcquireContextW(&rand_gen->hProvider, 0, 0, PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
    {
        xqc_log(log, XQC_LOG_ERROR, "|random|CryptAcquireContextW error|%ud|",
                (unsigned int)GetLastError());
        xqc_free(rand_gen->rand_buf.data);
        xqc_free(rand_gen);
        return NULL;
    }
#endif
    return rand_gen;
}

void 
xqc_random_generator_destroy(xqc_random_generator_t *rand_gen)
{
#ifdef XQC_SYS_WINDOWS
    CryptReleaseContext(rand_gen->hProvider, 0);
#else
    if (rand_gen->rand_fd != -1) {
        close(rand_gen->rand_fd);
    }
#endif
    xqc_free(rand_gen->rand_buf.data);
    xqc_free(rand_gen);
}

#ifdef XQC_HAVE_GETRANDOM
/*
 * Fill rand_buf with getrandom(), which needs no file descriptor and so
 * works without /dev, e.g. in a chroot, and when none is left to open.
 * Returns the bytes written, fewer than the buffer size if the kernel does
 * not have it (before Linux 3.17) or refuses it.
 */
static size_t
xqc_random_fill_getrandom(xqc_random_generator_t *rand_gen)
{
    size_t  total_read = 0;
    ssize_t bytes_read;

    while (total_read < rand_gen->rand_buf_size) {
        bytes_read = getrandom(rand_gen->rand_buf.data + total_read,
                               rand_gen->rand_buf_size - total_read, 0);
        if (bytes_read > 0) {
            total_read += bytes_read;

        } else if (bytes_read == -1 && errno == EINTR) {
            continue;

        } else {
            break;
        }
    }

    return total_read;
}
#endif

xqc_int_t
xqc_get_random(xqc_random_generator_t *rand_gen, u_char *buf, size_t need_len)
{
#ifndef XQC_SYS_WINDOWS 
    size_t total_read = 0;
    ssize_t bytes_read = 0;

    if ((size_t)rand_gen->rand_buf_offset >= rand_gen->rand_buf.len
        || rand_gen->rand_buf.len - (size_t)rand_gen->rand_buf_offset <= need_len) {

        /* not enough in rand_buf */
        total_read = 0;

#ifdef XQC_HAVE_GETRANDOM
        if (!rand_gen->use_dev_urandom) {
            total_read = xqc_random_fill_getrandom(rand_gen);
            if (total_read < rand_gen->rand_buf_size) {
                /* not on this kernel: read /dev/urandom from now on */
                rand_gen->use_dev_urandom = XQC_TRUE;
                total_read = 0;
            }
        }
#endif

        if (total_read == 0 && rand_gen->rand_fd == -1) {
            rand_gen->rand_fd
                = open("/dev/urandom", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (rand_gen->rand_fd == -1) {
                xqc_log(rand_gen->log, XQC_LOG_WARN, "|random|can not open /dev/urandom|\n");
                return XQC_ERROR;
            }
        }

        while (total_read < rand_gen->rand_buf_size) {

            bytes_read = read(rand_gen->rand_fd, 
                              rand_gen->rand_buf.data + total_read, 
                              rand_gen->rand_buf_size - total_read);

            if (bytes_read == -1) {
                if (errno == EINTR) {
                    continue;
                }

                if (errno == EAGAIN) {
                    break;
                }
            }

            if (bytes_read <= 0) {

                xqc_log(rand_gen->log, XQC_LOG_WARN, "|random|fail to read bytes from /dev/urandom|");

                close(rand_gen->rand_fd);
                rand_gen->rand_fd = -1;
                break;
            }

            total_read += bytes_read;
        }
 
        if (total_read < need_len) {
            xqc_log(rand_gen->log, XQC_LOG_WARN,
                    "|random|can not generate rand buf|%uz|%uz|", total_read, need_len);
            return XQC_ERROR;            
        }
        
        rand_gen->rand_buf_offset = 0;
        rand_gen->rand_buf.len = total_read;   
    }

    xqc_memcpy(buf, rand_gen->rand_buf.data + rand_gen->rand_buf_offset, need_len);

    rand_gen->rand_buf_offset += need_len;
#else
    /* CryptGenRandom() takes a DWORD length */
    if (need_len > MAXDWORD
        || !CryptGenRandom(rand_gen->hProvider, (DWORD)need_len, buf))
    {
        xqc_log(rand_gen->log, XQC_LOG_WARN,
                "|random|CryptGenRandom error|%ud|",
                (unsigned int)GetLastError());
        return XQC_ERROR;
    }
#endif
    return XQC_OK;
}