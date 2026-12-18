// SPDX-License-Identifier: MIT
//
// wexec - the only binary a witness campaign executes.
//
// Launcher mode (file descriptor 3 is open): read a job from fd 3, fork, and in
// the child set the requested login uid / uid / working directory and execve()
// the witness path with the witness argv; report the child pid on fd 4, wait
// for it and exit with its status. The launcher is itself placed at the
// witness's parent-image path and started with the parent argv, so sensors
// see the expected parent process.
//
// Stub mode (fd 3 closed): do nothing and exit 0 - or, when fd 5 is open,
// sleep 1.5 s first (the "long-lived" witness variant). The witness image is
// a copy of this binary, so no witness ever performs the behaviour its
// command line describes.
//
// Job format on fd 3 (NUL-separated): path, cwd, uid, loginuid ("-" = keep),
// slow ("0"/"1"), argc, argv[0..argc-1].

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAXJOB 65536
#define MAXARGS 4096

static int fd_open(int fd) { return fcntl(fd, F_GETFD) != -1 || errno != EBADF; }

int main(void)
{
    if (!fd_open(3)) {                                  /* stub mode */
        if (fd_open(5)) {
            struct timespec ts = {1, 500000000};
            nanosleep(&ts, NULL);
        }
        return 0;
    }

    static char job[MAXJOB];
    ssize_t n = 0, r;
    while (n < MAXJOB - 1 && (r = read(3, job + n, MAXJOB - 1 - n)) > 0)
        n += r;
    close(3);
    job[n] = '\0';

    static char *f[MAXARGS + 8];
    int nf = 0;
    for (char *p = job; p < job + n && nf < MAXARGS + 8; p += strlen(p) + 1)
        f[nf++] = p;
    if (nf < 6)
        return 120;
    const char *path = f[0], *cwd = f[1], *loginuid = f[3];
    int uid = atoi(f[2]), slow = atoi(f[4]), argc = atoi(f[5]);
    if (argc < 0 || 6 + argc > nf)
        return 121;
    static char *argv[MAXARGS + 1];
    for (int i = 0; i < argc; i++)
        argv[i] = f[6 + i];
    argv[argc] = NULL;
    char *envp[] = {"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C", NULL};

    pid_t c = fork();
    if (c < 0)
        return 124;
    if (c == 0) {
        close(4);
        if (slow) {
            int nul = open("/dev/null", O_RDONLY);
            if (nul >= 0 && nul != 5) { dup2(nul, 5); close(nul); }
        } else {
            close(5);
        }
        if (strcmp(loginuid, "-") != 0) {
            int lf = open("/proc/self/loginuid", O_WRONLY);
            if (lf >= 0) {
                if (write(lf, loginuid, strlen(loginuid)) < 0) { /* keep going */ }
                close(lf);
            }
        }
        if (chdir(cwd) != 0)
            _exit(122);
        if (uid != 0 && (setgid((gid_t)uid) != 0 || setuid((uid_t)uid) != 0))
            _exit(123);
        execve(path, argv, envp);
        _exit(127);
    }
    dprintf(4, "%d\n", (int)c);
    close(4);
    int st = 0;
    if (waitpid(c, &st, 0) < 0)
        return 125;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 126;
}
