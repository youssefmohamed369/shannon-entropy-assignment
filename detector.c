#include "detector.h"


#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024U * 1024U)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    size_t frequency[256] = {0};
    double entropy = 0.0;

    if (buf == NULL || len == 0)
        return 0.0;

    for (size_t i = 0; i < len; ++i)
        ++frequency[buf[i]];

    for (size_t i = 0; i < 256; ++i) {
        if (frequency[i] != 0) {
            double p = (double)frequency[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    struct stat st;
    int fd;
    uint8_t *buffer;
    size_t used = 0;
    double entropy;

    if (path == NULL)
        return -1;

    /* lstat checks the path itself, rather than following a symlink. */
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;

    /* Check the opened object too, protecting against path replacement. */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    buffer = malloc(SAMPLE_SIZE);
    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    while (used < SAMPLE_SIZE) {
        ssize_t n = read(fd, buffer + used, SAMPLE_SIZE - used);
        if (n > 0) {
            used += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            free(buffer);
            close(fd);
            return -1;
        }
    }

    close(fd);

    if (used == 0) {
        free(buffer);
        return 0;
    }

    entropy = shannon_entropy(buffer, used);
    free(buffer);
    return entropy >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    int dirfd;
    DIR *stream;
    struct stat dst;
    size_t count = 0;
    size_t dir_len;
    int needs_slash;

    if (dir == NULL || (max > 0 && flagged == NULL) || max == 0)
        return 0;

    /* O_NOFOLLOW prevents opening a directory through a symlink. */
    dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dirfd < 0)
        return 0;

    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        close(dirfd);
        return 0;
    }

    stream = fdopendir(dirfd);
    if (stream == NULL) {
        close(dirfd);
        return 0;
    }

    dir_len = strlen(dir);
    needs_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

    struct dirent *entry;
    while (count < max && (entry = readdir(stream)) != NULL) {
        struct stat est;
        size_t name_len;
        size_t path_len;
        char *full_path;
        int result;

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        if (fstatat(dirfd, entry->d_name, &est, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(est.st_mode))
            continue;

        name_len = strlen(entry->d_name);
        if (dir_len > SIZE_MAX - name_len - (size_t)needs_slash - 1)
            continue;
        path_len = dir_len + (size_t)needs_slash + name_len + 1;
        full_path = malloc(path_len);
        if (full_path == NULL)
            continue;

        memcpy(full_path, dir, dir_len);
        size_t offset = dir_len;
        if (needs_slash)
            full_path[offset++] = '/';
        memcpy(full_path + offset, entry->d_name, name_len + 1);

        result = looks_encrypted(full_path, threshold);
        if (result == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(stream);
    return count;
}
