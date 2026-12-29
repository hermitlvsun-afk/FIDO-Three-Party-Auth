/* 只在独立计数实验中编译。记录套接字实际写入长度，排除凭据文件和终端输出。 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>

static ssize_t count_write(int fd, const void *p, size_t n) {
    struct stat st;
    ssize_t sent = write(fd, p, n);
    if (sent > 0 && fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
        char line[64];
        int len = snprintf(line, sizeof line, "%zd\n", sent);
        if (write(STDERR_FILENO, line, len) != len) _exit(1);
    }
    return sent;
}

#define write count_write
#include "app/main.c"
