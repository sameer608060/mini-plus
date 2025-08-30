/* contained.c — compact educational container with caps drop, seccomp, rlimits, netns
 * Build: gcc -O2 -Wall contained.c -o contained -lcap -lseccomp
 * Use:   sudo ./contained -m <rootfs> -u <uid_in_container> -c </path/in/container> [args...]
 * Ex:    sudo ./contained -m ./rootfs -u 0 -c /bin/sh
 */
#define _GNU_SOURCE
#include <sched.h>
#include <seccomp.h>
#include <sys/capability.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void die(const char *msg){ perror(msg); exit(EXIT_FAILURE); }
static void usage(const char *p){
    fprintf(stderr, "Usage: %s -m <rootfs> -u <uid> -c <cmd> [args...]\n", p); exit(1);
}
static int make_dir(const char *p, mode_t mode){
    struct stat st; if (!stat(p,&st)) return 0; return mkdir(p,mode);
}
static void ensure_dir(const char *p){
    struct stat st; if (stat(p,&st)) die(p); if (!S_ISDIR(st.st_mode)){ errno=ENOTDIR; die(p); }
}
static int pivot_root_sys(const char *new_root, const char *put_old){
    return syscall(SYS_pivot_root, new_root, put_old);
}

/* ---- Capabilities: drop everything ---- */
static void drop_all_caps(void){
    cap_t caps = cap_init();
    if (!caps) die("cap_init");
    if (cap_set_proc(caps)) die("cap_set_proc");
    cap_free(caps);
    /* Also clear ambient & bounding (best-effort) */
#ifdef PR_CAPBSET_DROP
    for (int i=0;i<64;i++) prctl(PR_CAPBSET_DROP, i, 0, 0, 0);
#endif
#ifdef PR_SET_SECUREBITS
    /* SECBIT_NO_SETUID_FIXUP | SECBIT_NOROOT etc. are optional; keep simple */
#endif
}

/* ---- Seccomp: block a few known-dangerous syscalls; allow the rest ----
 * Mirrors the blog’s idea of banning specific risky calls like NUMA placement
 * and userfaultfd while otherwise being permissive. See “Disallowed System Calls”
 * section in the article. */
static void install_seccomp(void){
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("PR_SET_NO_NEW_PRIVS");
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) die("seccomp_init");

    int rc = 0;
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(userfaultfd), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(mbind), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(migrate_pages), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(move_pages), 0);
    rc |= seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(set_mempolicy), 0);
    if (rc) die("seccomp_rule_add");
    if (seccomp_load(ctx)) die("seccomp_load");
    seccomp_release(ctx);
}

/* ---- Resource limits: modest ceilings to prevent easy DoS ---- */
static void set_rlimits(void){
    struct rlimit rl;
    /* Limit address space (1 GiB) */
    rl.rlim_cur = rl.rlim_max = (rlim_t)1ULL<<30; if (setrlimit(RLIMIT_AS, &rl)) {}
    /* Limit file size (256 MiB) */
    rl.rlim_cur = rl.rlim_max = (rlim_t)256ULL<<20; setrlimit(RLIMIT_FSIZE, &rl);
    /* Limit open files */
    rl.rlim_cur = rl.rlim_max = 1024; setrlimit(RLIMIT_NOFILE, &rl);
    /* Limit number of processes (256) */
    rl.rlim_cur = rl.rlim_max = 256; setrlimit(RLIMIT_NPROC, &rl);
}

/* Try to bring loopback up if /bin/ip exists in the container */
static void maybe_up_lo(void){
    if (access("/bin/ip", X_OK)==0) {
        if (fork()==0){
            execl("/bin/ip","ip","link","set","lo","up",(char*)NULL);
            _exit(127);
        } else {
            int st=0; wait(&st);
        }
    }
}

int main(int argc, char **argv){
    const char *rootfs = NULL;
    char **cmd = NULL;
    uid_t want_uid = 0;

    /* Parse: -m rootfs -u uid -c cmd ... */
    for (int i=1;i<argc;i++){
        if (!strcmp(argv[i],"-m") && i+1<argc) rootfs = argv[++i];
        else if (!strcmp(argv[i],"-u") && i+1<argc) { if (sscanf(argv[++i], "%u", &want_uid)!=1) usage(argv[0]); }
        else if (!strcmp(argv[i],"-c") && i+1<argc) { cmd = &argv[i+1]; break; }
        else usage(argv[0]);
    }
    if (!rootfs || !cmd) usage(argv[0]);

    /* Namespaces: mount, pid, uts, ipc, net (network) */
    if (unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET) < 0)
        die("unshare");

    /* Don’t propagate mounts back to host */
    if (mount(NULL, "/", NULL, MS_REC|MS_PRIVATE, NULL) < 0) die("MS_PRIVATE");

    pid_t child = fork(); if (child<0) die("fork");
    if (child==0){
        /* Child is PID 1 in the new PID namespace */
        if (sethostname("contained", 9) < 0) die("sethostname");

        /* Mount choreography: bind rootfs → pivot_root → unmount old root → mount /proc */
        ensure_dir(rootfs);
        if (mount(rootfs, rootfs, NULL, MS_BIND|MS_REC, NULL) < 0) die("bind rootfs");
        char oldroot[4096]; snprintf(oldroot,sizeof(oldroot), "%s/.oldroot", rootfs);
        if (make_dir(oldroot, 0755) < 0) die("mkdir .oldroot");
        if (chdir(rootfs) < 0) die("chdir rootfs");
        if (pivot_root_sys(".", ".oldroot") < 0) die("pivot_root");
        if (chdir("/") < 0) die("chdir /");
        if (umount2("/.oldroot", MNT_DETACH) < 0) die("umount .oldroot");
        rmdir("/.oldroot");
        make_dir("/proc", 0555);
        if (mount("proc", "/proc", "proc", 0, NULL) < 0) die("mount /proc");

        /* Basic resource caps */
        set_rlimits();

        /* Switch uid/gid inside (simple case: same gid as uid) */
        if (setgid(want_uid) || setuid(want_uid)) die("setuid/setgid");

        /* Drop all capabilities now that mounts are done */
        drop_all_caps();

        /* Install a small syscall filter (allow-by-default + blacklist a few) */
        install_seccomp();

        /* Try to bring up loopback (best effort) */
        maybe_up_lo();

        /* Exec the requested command */
        execv(cmd[0], cmd);
        perror("execv");
        char *shargv[] = { "/bin/sh", "-c", (char*)cmd[0], NULL };
        execv("/bin/sh", shargv);
        die("exec");
    }

    int status=0; if (waitpid(child,&status,0)<0) die("waitpid");
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128+WTERMSIG(status);
    return 0;
}
