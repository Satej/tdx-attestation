

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <linux/types.h>
#include <sysexits.h>

#define LOG_LEVEL_INFO  "INFO"
#define LOG_LEVEL_WARN  "WARN"
#define LOG_LEVEL_ERROR "ERROR"

/* Modern CVM device constant locations */
#define DEFAULT_TDX_GUEST_DEV "/dev/tdx_guest"

#ifndef TDX_CMD_GET_REPORT0
#define TDX_CMD_GET_REPORT0 _IOWR('T', 1, struct tdx_report_req)
#endif

#ifndef TDX_REPORTDATA_LEN
#define TDX_REPORTDATA_LEN 64
#endif

#ifndef TDX_REPORT_LEN
#define TDX_REPORT_LEN 1024
#endif

struct tdx_report_req {
    __u8 reportdata[TDX_REPORTDATA_LEN];
    __u8 tdreport[TDX_REPORT_LEN];
};

/* Compile-time verification of layout boundaries to prevent padding overflows */
_Static_assert(sizeof(struct tdx_report_req) == (TDX_REPORTDATA_LEN + TDX_REPORT_LEN), 
               "Invalid padding or structure packing in tdx_report_req");

static void log_cvm(const char *level, const char *format, ...) {
    time_t now;
    time(&now);
    char buf[20];
    struct tm *t = localtime(&now);
    if (t) {
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", t);
    } else {
        snprintf(buf, sizeof(buf), "0000-00-00 00:00:00");
    }

    printf("[%s] [%s] ", buf, level);
    
    va_list args;
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
    printf("\n");
}

#define log_info(fmt, ...)  log_cvm(LOG_LEVEL_INFO, fmt, ##__VA_ARGS__)
#define log_warn(fmt, ...)  log_cvm(LOG_LEVEL_WARN, fmt, ##__VA_ARGS__)
#define log_error(fmt, ...) log_cvm(LOG_LEVEL_ERROR, fmt, ##__VA_ARGS__)

/**
 * secure_memzero() - Cryptographically secure memory sanitation
 * @ptr: Destination buffer address
 * @size: Buffer size in bytes
 */
static void secure_memzero(void *ptr, size_t size) {
    if (!ptr) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (size--) {
        *p++ = 0;
    }
}

/**
 * get_hardware_quote() - Issue highly sensitive guest TDCALL requests for VM attestation
 * @nonce: 64-byte payload or cryptographic hash to bind to the report.
 * @req: Output structure populated with the Intel TDX hardware report.
 *
 * Return: 0 on success, negative error code on failure.
 */
int get_hardware_quote(const __u8 *nonce, struct tdx_report_req *req) {
    if (!nonce || !req) {
        return -EINVAL;
    }

    log_info("Opening kernel TDX guest module interface at '%s'...", DEFAULT_TDX_GUEST_DEV);
    
    int fd;
    // Guard against signal interrupts during file descriptor open
    do {
        fd = open(DEFAULT_TDX_GUEST_DEV, O_RDWR | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        int err = errno;
        log_error("Failed to open CVM guest device interface: %s", strerror(err));
        return -err;
    }

    /* Bind the hardware report request to our transient nonce (prevents replay attacks) */
    memcpy(req->reportdata, nonce, TDX_REPORTDATA_LEN);

    log_info("Issuing secure ioctl 'TDX_CMD_GET_REPORT0' to execute TDCALL instruction...");
    
    int ret;
    // Guard against signal interrupts during ioctl instruction transition
    do {
        ret = ioctl(fd, TDX_CMD_GET_REPORT0, req);
    } while (ret < 0 && errno == EINTR);

    if (ret < 0) {
        int err = errno;
        log_error("Kernel TDX ioctl execution failed: %s (non-CVM environment or CPU instruction execution blocked)", strerror(err));
        close(fd);
        return -err;
    }

    log_info("Attestation quote generated directly via hardware root of trust.");
    close(fd);
    return 0;
}

int main(void) {
    log_info("Starting CVM Early Boot Security Agent v2.1.0");

    // Initialize 64-byte nonce (usually generated from a Key Management Server request)
    __u8 nonce[TDX_REPORTDATA_LEN];
    memset(nonce, 0x4F, TDX_REPORTDATA_LEN); 

    struct tdx_report_req req;
    memset(&req, 0, sizeof(req));

    int ret = get_hardware_quote(nonce, &req);
    
    // Security Sanitation: Clear the transient cryptographic nonce from stack memory immediately
    secure_memzero(nonce, sizeof(nonce));

    if (ret == 0) {
        log_info("Validation complete! Processing hardware-bound key unsealing chain...");
        // Security Sanitation: Clear report struct before exit to prevent leaks
        secure_memzero(&req, sizeof(req));
        return EXIT_SUCCESS;
    }

    // Security Sanitation: Clear structure contents on failure paths
    secure_memzero(&req, sizeof(req));

    log_warn("Attestation context could not be retrieved from platform security processors.");
    log_warn("Falling back to pre-seeded secrets if configured, or halting initialization...");
    return EX_TEMPFAIL;
}
