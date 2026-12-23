/* Local files for roles_app.c. The directory represents one device and one
 * account. Real deployments keep keys and trusted versions independently of
 * the encrypted snapshots. This directory alone cannot prevent rollback. */
#pragma once
#include "fido.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool read_all(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        p += r;
        n -= (size_t)r;
    }
    return true;
}

static bool write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        p += r;
        n -= (size_t)r;
    }
    return true;
}

static bool random32(uint8_t out[32]) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    bool ok = read_all(fd, out, 32);
    return close(fd) == 0 && ok;
}

static bool read_file(const char *name, uint8_t *p, size_t n) {
    struct stat st;
    int fd = open(name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_uid == getuid() && !(st.st_mode & 0077) &&
              st.st_size == (off_t)n && read_all(fd, p, n);
    return close(fd) == 0 && ok;
}

static bool create_file(const char *name, const uint8_t *p, size_t n) {
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    bool ok = write_all(fd, p, n) && fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

static bool sync_dir(void) {
    int fd = open(".", O_DIRECTORY | O_RDONLY);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

static bool empty_dir(void) {
    DIR *dir = opendir(".");
    if (!dir) return false;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) break;
    }
    bool ok = !entry && !errno;
    return closedir(dir) == 0 && ok;
}

/* A pending run requires reconciliation. Never overwrite it on startup. */
static bool begin_run(const char *path, bool enroll, bool dual) {
    struct stat st;
    int fd = open(path, O_DIRECTORY | O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    bool ok = fstat(fd, &st) == 0 && st.st_uid == getuid() &&
              !(st.st_mode & 0077) && fchdir(fd) == 0;
    if (close(fd) || !ok) return false;

    unsigned profile = fido_credential_profile();
    const uint8_t mode[] = {dual, (uint8_t)(profile >> 8), (uint8_t)profile};
    uint8_t previous[sizeof mode];
    if (enroll) {
        if (!empty_dir()) return false;
    } else if (!read_file("profile", previous, sizeof previous) ||
               memcmp(previous, mode, sizeof mode)) {
        return false;
    }
    return create_file("pending", NULL, 0) &&
           (!enroll || create_file("profile", mode, sizeof mode)) && sync_dir();
}

typedef struct {
    const char *path;
    uint64_t version;
    uint8_t key[32];
} Store;

static bool open_key(Store *s, const char *name, bool enroll) {
    if (enroll) return random32(s->key) && create_file(name, s->key, 32);
    return read_file(name, s->key, 32);
}

/* One file = big-endian version (8 bytes) followed by the library's blob. */
static uint8_t *read_snapshot(Store *s, size_t n) {
    uint8_t *file = malloc(8 + n);
    if (!file || !read_file(s->path, file, 8 + n)) {
        free(file);
        return NULL;
    }
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | file[i];
    if (!v || v == UINT64_MAX) {
        free(file);
        return NULL;
    }
    s->version = v;
    return file;
}

static bool commit(Store *s, const uint8_t *blob, size_t n) {
    uint64_t next = s->version + 1;
    uint8_t header[8];
    for (int i = 0; i < 8; ++i) header[i] = (uint8_t)(next >> (56 - 8*i));
    char temp[] = ".snapshot-XXXXXX";
    int fd = mkstemp(temp);
    if (fd < 0) return false;
    bool ok = write_all(fd, header, 8) && write_all(fd, blob, n) && fsync(fd) == 0;
    if (close(fd) || !ok || rename(temp, s->path)) {
        unlink(temp);
        return false;
    }
    if (!sync_dir()) return false;
    s->version = next;
    return true;
}
