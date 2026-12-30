/*
 * leak-smoke: the kernel leak check (OxideBSD-doc ROADMAP.md §3.11: "no memory leaks in the
 * kernel, libc or userland"). A leak is memory that stays gone after everything that used it has
 * exited, so each workload here runs in a child that exits, many times, and the kernel's own
 * counters are read around the run:
 *
 *     warm up (3 runs)  ->  settle  ->  snapshot  ->  N runs  ->  settle  ->  snapshot
 *
 * The warm-up lets bounded caches (the page cache, the buffer cache, vnodes, the name cache) fill
 * first, so what grows past it is growth without a bound. `leak-smoke <name>` runs one workload,
 * `leak-smoke list` prints the names; /usr/tests/leak/run.sh runs them all. Exit status: 0 no
 * leak, 1 a leak, 2 the workload itself failed or a usage error.
 *
 * Counters (sysctl): vm.kheap.used (the kernel heap's frames are mapped once at boot, so only its
 * own use shows a leak in it), free frames, vnodes, open file descriptions, processes, threads.
 * The page cache and the buffer cache are printed, not judged: they are bounded by design.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <mqueue.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/random.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

static const char *dir = "/tmp/leak-smoke";

static void msleep(int ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
	nanosleep(&ts, NULL);
}

static char *path_of(const char *what)
{
	static char buf[4][128];
	static int n;
	char *p = buf[n++ & 3];
	snprintf(p, 128, "%s/%s.%d", dir, what, (int)getpid());
	return p;
}

/* ---- the counters ------------------------------------------------------------------------- */

/* The modules that hold kernel heap (`kern.module.<name>.alloc`): where a heap leak is, if it is in one. */
static const char *const modules[] = { "native_abi", "vfs", "oxfs", "posix_compat", "signal", "socket",
	"procfs", "tmpfs", "devfs", "nullfs", "sysctl", "clock", "vfork", "procctl", "msdosfs", "cd9660" };
#define NMOD (sizeof modules / sizeof modules[0])

struct snap {
	unsigned long heap, frames_free, frames_wired, vnodes, files, procs, threads;
	unsigned long cache_pages, bufspace;
	unsigned long mod_bytes[NMOD], mod_allocs[NMOD];
};

static unsigned long get(const char *name)
{
	union { unsigned u; unsigned long l; } v = { 0 };
	size_t len = sizeof v;
	if (sysctlbyname(name, &v, &len, 0, 0) < 0) {
		fprintf(stderr, "leak-smoke: sysctl %s: %s\n", name, strerror(errno));
		exit(2);
	}
	return len == sizeof v.u ? v.u : v.l;
}

/* 0 for a module that isn't loaded. */
static unsigned long get_quiet(const char *name)
{
	union { unsigned u; unsigned long l; } v = { 0 };
	size_t len = sizeof v;
	if (sysctlbyname(name, &v, &len, 0, 0) < 0)
		return 0;
	return len == sizeof v.u ? v.u : v.l;
}

static void snap(struct snap *s)
{
	for (size_t m = 0; m < NMOD; m++) {
		char n[64];
		snprintf(n, sizeof n, "kern.module.%s.alloc", modules[m]);
		s->mod_bytes[m] = get_quiet(n);
		snprintf(n, sizeof n, "kern.module.%s.allocs", modules[m]);
		s->mod_allocs[m] = get_quiet(n);
	}
	s->heap = get("vm.kheap.used");
	s->frames_free = get("vm.stats.vm.v_free_count");
	s->frames_wired = get("vm.stats.vm.v_wire_count");
	/* Free vnodes are a cache, kept until `kern.maxvnodes`: only those in use count. */
	s->vnodes = get("vfs.numvnodes") - get("vfs.freevnodes");
	s->files = get("kern.openfiles");
	s->procs = get("kern.nprocs");
	s->threads = get("kern.nthreads");
	s->cache_pages = get("vm.pagecache.pages");
	s->bufspace = get("vfs.bufspace");
}

static void show_tcp(const char *when)
{
	char buf[512];
	size_t len = sizeof buf - 1;
	if (sysctlbyname("net.inet.tcp.sockets", buf, &len, 0, 0) == 0) {
		buf[len] = 0;
		printf("leak-smoke:   tcp %s: %s\n", when, buf);
	}
}

/* Waits for work the kernel finishes later (deferred releases, reaping, the tick's own tasks). */
static void settle(struct snap *s)
{
	sync();
	for (int i = 0; i < 40; i++) {
		struct snap a, b;
		msleep(100);
		snap(&a);
		msleep(100);
		snap(&b);
		if (a.heap == b.heap && a.frames_free == b.frames_free && a.files == b.files &&
		    a.procs == b.procs && a.vnodes == b.vnodes) {
			*s = b;
			return;
		}
	}
	snap(s);
}

/* ---- running a workload ------------------------------------------------------------------- */

typedef int (*work_fn)(int i);

/* One run: in a child that exits, so what it leaves behind is the kernel's to give back. */
static int run_child(work_fn fn, int i)
{
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		alarm(60); /* a hang kills the child, not the check */
		_exit(fn(i));
	}
	int status = -1;
	waitpid(pid, &status, 0);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* ---- the workloads ------------------------------------------------------------------------ */

static int reap(pid_t p)
{
	int st = -1;
	if (waitpid(p, &st, 0) != p)
		return 1;
	return !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static int w_fork(int i)
{
	for (int k = 0; k < 4; k++) {
		pid_t p = fork();
		if (p < 0)
			return 1;
		if (p == 0)
			_exit(0);
		if (reap(p))
			return 1;
	}
	return 0;
}

static int w_forkcow(int i)
{
	size_t len = 2u << 20;
	char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (m == MAP_FAILED)
		return 1;
	memset(m, 1, len);
	pid_t p = fork();
	if (p < 0)
		return 1;
	if (p == 0) {
		memset(m, 2, len / 2); /* copies half; the rest stays shared until exit */
		_exit(0);
	}
	return reap(p);
}

static int exec_wait(const char *path, char *const argv[], int vfork_it)
{
	pid_t p = vfork_it ? vfork() : fork();
	if (p < 0)
		return 1;
	if (p == 0) {
		int fd = open("/dev/null", O_WRONLY);
		if (fd >= 0) {
			dup2(fd, 1);
			dup2(fd, 2);
		}
		execv(path, argv);
		_exit(127);
	}
	return reap(p);
}

static int w_exec_static(int i)
{
	char *argv[] = { "true", NULL };
	return exec_wait("/bin/true", argv, 0);
}

static int w_exec_dynamic(int i)
{
	char *argv[] = { "id", NULL };
	return exec_wait("/usr/bin/id", argv, 0);
}

static int w_vfork(int i)
{
	char *argv[] = { "true", NULL };
	if (exec_wait("/bin/true", argv, 1))
		return 1;
	pid_t p = vfork();
	if (p < 0)
		return 1;
	if (p == 0)
		_exit(0);
	return reap(p);
}

/* execve that fails, at every point it can: nothing it built may stay behind. */
static int w_exec_fail(int i)
{
	char *argv[] = { "x", NULL };
	char *envp[] = { NULL };
	char *p = path_of("execfail");
	int fd;

	execve("/nonexistent", argv, envp);
	execve("/tmp", argv, envp);
	execve("/etc/passwd", argv, envp); /* not executable */

	fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755); /* no #!, not an ELF */
	write(fd, "hello\n", 6);
	close(fd);
	execve(p, argv, envp);

	fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755); /* an ELF header with nothing behind it */
	unsigned char hdr[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
	hdr[16] = 2; /* ET_EXEC */
	hdr[18] = 62; /* x86-64 */
	hdr[32] = 64; /* e_phoff */
	hdr[54] = 56; /* e_phentsize */
	hdr[56] = 4; /* e_phnum, past the end of the file */
	write(fd, hdr, sizeof hdr);
	close(fd);
	execve(p, argv, envp);

	fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755); /* a #! naming nothing */
	write(fd, "#!/nonexistent/interp\n", 22);
	close(fd);
	execve(p, argv, envp);

	size_t big = 3u << 20; /* E2BIG */
	char *arg = malloc(big);
	if (arg) {
		memset(arg, 'a', big - 1);
		arg[big - 1] = 0;
		char *bigv[] = { "true", arg, NULL };
		execve("/bin/true", bigv, envp);
		free(arg);
	}
	unlink(p);
	return 0;
}

static int w_mmap_anon(int i)
{
	size_t len = 4u << 20;
	char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (m == MAP_FAILED)
		return 1;
	for (size_t o = 0; o < len; o += 4096)
		m[o] = 1;
	mprotect(m, len / 4, PROT_READ);
	munmap(m + len / 2, len / 8); /* a hole */
	void *n = mmap(0, len, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
	(void)n; /* PROT_NONE, left for exit */
	return 0; /* the rest stays mapped */
}

static int w_mmap_shared_anon(int i)
{
	size_t len = 1u << 20;
	char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
	if (m == MAP_FAILED)
		return 1;
	memset(m, 1, len);
	pid_t p = fork();
	if (p < 0)
		return 1;
	if (p == 0) {
		memset(m, 2, len);
		_exit(0);
	}
	if (reap(p))
		return 1;
	if (m[100] != 2)
		return 1;
	munmap(m, len / 2); /* half goes, half stays for exit */
	return 0;
}

/* CLEANUP.md §3: "a shared file mapping's pages appear not to be freed". */
static int w_mmap_file_shared(int i)
{
	size_t len = 1u << 20;
	char *p = path_of("mapshared");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || ftruncate(fd, len) < 0)
		return 1;
	char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED)
		return 1;
	for (size_t o = 0; o < len; o += 4096)
		m[o] = (char)o;
	msync(m, len, MS_SYNC);
	munmap(m, len / 2);
	close(fd);
	unlink(p); /* the other half is still mapped, and now nameless */
	return 0;
}

static int w_mmap_file_shared_unmapped(int i)
{
	size_t len = 1u << 20;
	char *p = path_of("mapshared2");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || ftruncate(fd, len) < 0)
		return 1;
	for (int k = 0; k < 3; k++) {
		char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (m == MAP_FAILED)
			return 1;
		for (size_t o = 0; o < len; o += 4096)
			m[o] = (char)k;
		munmap(m, len);
	}
	close(fd);
	unlink(p);
	return 0;
}

static int w_mmap_file_private(int i)
{
	size_t len = 512u << 10;
	char *p = path_of("mapprivate");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || ftruncate(fd, len) < 0)
		return 1;
	char *m = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (m == MAP_FAILED)
		return 1;
	for (size_t o = 0; o < len; o += 4096)
		m[o] = 1; /* each write copies */
	pid_t c = fork();
	if (c == 0) {
		m[0] = 9;
		_exit(0);
	}
	if (reap(c))
		return 1;
	close(fd);
	unlink(p);
	return 0; /* still mapped */
}

/* CLEANUP.md §3: a cache entry stays in use until exit, and writing a mapped file holds copies. */
static int w_pagecache(int i)
{
	size_t len = 256u << 10;
	char *p = path_of("pcache");
	char *buf = malloc(len);
	if (!buf)
		return 1;
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	for (int k = 0; k < 6; k++) {
		memset(buf, 'a' + k, len);
		if (pwrite(fd, buf, len, 0) != (ssize_t)len)
			return 1;
		char *m = mmap(0, len, PROT_READ, MAP_SHARED, fd, 0);
		if (m == MAP_FAILED)
			return 1;
		volatile char sink = 0;
		for (size_t o = 0; o < len; o += 4096)
			sink += m[o];
		(void)sink;
		if (k & 1)
			munmap(m, len); /* the others stay mapped over the next write */
	}
	close(fd);
	unlink(p);
	free(buf);
	return 0;
}

/* Executing a file, rewriting it, executing it again: the cache must retire the old pages. */
static int w_exec_rewritten(int i)
{
	char *p = path_of("rewritten");
	int src = open("/bin/true", O_RDONLY);
	if (src < 0)
		return 1;
	for (int k = 0; k < 3; k++) {
		int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755);
		if (fd < 0)
			return 1;
		char b[4096];
		ssize_t n;
		lseek(src, 0, SEEK_SET);
		while ((n = read(src, b, sizeof b)) > 0)
			write(fd, b, n);
		close(fd);
		char *argv[] = { "x", NULL };
		if (exec_wait(p, argv, 0))
			return 1;
	}
	unlink(p);
	return 0;
}

/* CLEANUP.md §3: a handler left by siglongjmp leaves its saved context in the kernel. */
static sigjmp_buf jb;

static void jump(int sig)
{
	siglongjmp(jb, sig);
}

static int w_sigjmp(int i)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = jump;
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGSEGV, &sa, NULL);
	for (int k = 0; k < 100; k++) {
		if (sigsetjmp(jb, 1) == 0) {
			if (k & 1)
				raise(SIGUSR1);
			else
				*(volatile int *)0 = 1;
		}
	}
	return 0;
}

/* A handler left by siglongjmp must not stop later signals reaching a thread that makes no system
 * calls: the timer has to deliver SIGALRM to this spinning loop. */
static volatile int alarmed;

static void on_alarm(int sig)
{
	alarmed = 1;
}

static int w_sigjmp_spin(int i)
{
	static char alt[32768];
	stack_t ss = { .ss_sp = alt, .ss_size = sizeof alt }, cur;
	sigaltstack(&ss, NULL);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = jump;
	sa.sa_flags = SA_ONSTACK;
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_handler = on_alarm;
	sa.sa_flags = 0;
	sigaction(SIGALRM, &sa, NULL);
	alarmed = 0;
	if (sigsetjmp(jb, 1) == 0)
		raise(SIGUSR1);
	/* Left the handler on the alternate stack: it is no longer in use (the first system call
	 * after the jump notices). */
	getpid();
	if (sigaltstack(NULL, &cur) != 0 || (cur.ss_flags & SS_ONSTACK))
		return 1;
	struct itimerval it = { { 0, 0 }, { 0, 30000 } };
	setitimer(ITIMER_REAL, &it, NULL);
	for (volatile long n = 0; n < 400000000L && !alarmed; n++)
		;
	return !alarmed;
}

static volatile int hits;

static void count(int sig, siginfo_t *si, void *uc)
{
	hits++;
}

static int w_signals(int i)
{
	static char alt[32768];
	stack_t ss = { .ss_sp = alt, .ss_size = sizeof alt };
	sigaltstack(&ss, NULL);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = count;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGUSR2, &sa, NULL);
	sigaction(SIGRTMIN, &sa, NULL);
	for (int k = 0; k < 100; k++) {
		raise(SIGUSR1);
		kill(getpid(), SIGUSR2);
		sigqueue(getpid(), SIGRTMIN, (union sigval){ .sival_int = k });
	}
	sigset_t all, old;
	sigfillset(&all);
	sigprocmask(SIG_BLOCK, &all, &old);
	for (int k = 0; k < 20; k++)
		raise(SIGUSR1);
	sigprocmask(SIG_SETMASK, &old, NULL);
	return hits < 100;
}

static void *thr(void *a)
{
	msleep(1);
	return a;
}

static void *thr_block(void *a)
{
	char c;
	read(*(int *)a, &c, 1);
	return 0;
}

static int w_thread(int i)
{
	pthread_t t[6];
	for (int k = 0; k < 6; k++)
		if (pthread_create(&t[k], 0, thr, 0))
			return 1;
	for (int k = 0; k < 6; k++)
		pthread_join(t[k], 0);
	pthread_attr_t at;
	pthread_attr_init(&at);
	pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
	for (int k = 0; k < 4; k++)
		if (pthread_create(&t[k], &at, thr, 0))
			return 1;
	msleep(20);
	return 0;
}

/* The group dies while threads are still running and blocked in the kernel. */
static int w_thread_exit_group(int i)
{
	int fds[2];
	if (pipe(fds))
		return 1;
	pthread_t t[4];
	for (int k = 0; k < 4; k++)
		if (pthread_create(&t[k], 0, thr_block, &fds[0]))
			return 1;
	msleep(5);
	return 0; /* _exit takes the blocked threads with it */
}

static int w_pipe(int i)
{
	int fds[2];
	char b[4096];
	memset(b, 1, sizeof b);
	if (pipe(fds))
		return 1;
	write(fds[1], b, sizeof b);
	read(fds[0], b, sizeof b);
	int nb[2];
	if (pipe2(nb, O_NONBLOCK))
		return 1;
	while (write(nb[1], b, sizeof b) > 0)
		; /* full */
	pid_t p = fork();
	if (p == 0)
		_exit(0); /* the child holds both ends too, with data unread */
	return reap(p);
}

/* Descriptors in flight in a socket nobody reads must be freed with it. */
static int w_scm_rights(int i)
{
	int types[2] = { SOCK_STREAM, SOCK_DGRAM };
	for (int t = 0; t < 2; t++) {
		int sv[2];
		if (socketpair(AF_UNIX, types[t], 0, sv))
			return 1;
		for (int k = 0; k < 4; k++) {
			int pp[2];
			if (pipe(pp))
				return 1;
			char c = 'x', cbuf[CMSG_SPACE(2 * sizeof(int))];
			struct iovec iov = { &c, 1 };
			struct msghdr mh = { 0 };
			mh.msg_iov = &iov;
			mh.msg_iovlen = 1;
			mh.msg_control = cbuf;
			mh.msg_controllen = sizeof cbuf;
			struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
			cm->cmsg_level = SOL_SOCKET;
			cm->cmsg_type = SCM_RIGHTS;
			cm->cmsg_len = CMSG_LEN(2 * sizeof(int));
			memcpy(CMSG_DATA(cm), pp, 2 * sizeof(int));
			if (sendmsg(sv[0], &mh, 0) < 0)
				return 1;
			close(pp[0]);
			close(pp[1]);
		}
		if (t == 0) {
			close(sv[0]); /* nothing received: the fds in flight are only the socket's */
			close(sv[1]);
		}
		/* the datagram pair stays open to exit */
	}
	/* a socket that carries itself */
	int s[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, s))
		return 1;
	char c = 'x', cbuf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &c, 1 };
	struct msghdr mh = { 0 };
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof cbuf;
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &s[0], sizeof(int));
	sendmsg(s[0], &mh, 0);
	close(s[0]);
	close(s[1]);
	return 0;
}

static int w_unix(int i)
{
	char *p = path_of("sock");
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	snprintf(sun.sun_path, sizeof sun.sun_path, "%s", p);
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	if (l < 0 || bind(l, (void *)&sun, sizeof sun) || listen(l, 8))
		return 1;
	int c[3];
	for (int k = 0; k < 3; k++) {
		c[k] = socket(AF_UNIX, SOCK_STREAM, 0);
		if (connect(c[k], (void *)&sun, sizeof sun))
			return 1;
	}
	int a = accept(l, 0, 0);
	char b[16] = "hello";
	write(c[0], b, 6);
	read(a, b, sizeof b);
	close(a);
	close(c[0]); /* two connections left unaccepted in the backlog */
	close(l);
	unlink(p);
	return 0;
}

static int w_tcp(int i)
{
	struct sockaddr_in sin = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t sl = sizeof sin;
	int l = socket(AF_INET, SOCK_STREAM, 0);
	if (l < 0 || bind(l, (void *)&sin, sizeof sin) || listen(l, 8) || getsockname(l, (void *)&sin, &sl))
		return 1;
	char b[2000];
	memset(b, 1, sizeof b);
	for (int k = 0; k < 4; k++) {
		int c = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(c, (void *)&sin, sizeof sin))
			return 1;
		int a = accept(l, 0, 0);
		if (a < 0)
			return 1;
		write(c, b, sizeof b);
		read(a, b, sizeof b);
		if (k == 1) {
			struct linger lg = { 1, 0 }; /* closes with a reset */
			setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
		}
		if (k & 1) {
			close(c);
			close(a);
		} else {
			close(a);
			close(c);
		}
	}
	int c = socket(AF_INET, SOCK_STREAM, 0); /* connected, never accepted */
	if (connect(c, (void *)&sin, sizeof sin))
		return 1;
	int d = socket(AF_INET, SOCK_STREAM, 0); /* never connected */
	(void)d;
	close(l); /* with c still in the queue */
	return 0;
}

static int w_udp(int i)
{
	struct sockaddr_in sin = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t sl = sizeof sin;
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0 || bind(s, (void *)&sin, sizeof sin) || getsockname(s, (void *)&sin, &sl))
		return 1;
	char b[512] = "x";
	for (int k = 0; k < 10; k++)
		sendto(s, b, sizeof b, 0, (void *)&sin, sizeof sin);
	recv(s, b, sizeof b, 0);
	int r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (r >= 0)
		close(r);
	return 0; /* datagrams left queued in s */
}

static int w_files(int i)
{
	char *d = path_of("files");
	char a[160], b[160], c[160];
	if (mkdir(d, 0700))
		return 1;
	snprintf(a, sizeof a, "%s/a", d);
	snprintf(b, sizeof b, "%s/b", d);
	snprintf(c, sizeof c, "%s/c", d);
	char buf[8192];
	memset(buf, 7, sizeof buf);
	int fd = open(a, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	for (int k = 0; k < 16; k++)
		write(fd, buf, sizeof buf);
	fsync(fd);
	ftruncate(fd, 3000);
	ftruncate(fd, 1u << 24); /* sparse */
	pwrite(fd, buf, sizeof buf, (1u << 24) - 100);
	close(fd);
	rename(a, b);
	link(b, a);
	symlink(b, c);
	char t[160];
	readlink(c, t, sizeof t);
	struct stat st;
	stat(c, &st);
	lstat(c, &st);
	chmod(b, 0640);
	int tfd = open(b, O_WRONLY);
	if (tfd >= 0) {
		ftruncate(tfd, 0);
		close(tfd);
	}
	unlink(c);
	unlink(a);
	int u = open(b, O_RDWR); /* unlinked while open */
	unlink(b);
	write(u, buf, sizeof buf);
	close(u);
	return rmdir(d);
}

static int w_dirs(int i)
{
	char *d = path_of("dirs");
	if (mkdir(d, 0700))
		return 1;
	char f[200];
	for (int k = 0; k < 60; k++) {
		snprintf(f, sizeof f, "%s/file-with-a-longish-name-%04d", d, k);
		int fd = open(f, O_CREAT | O_WRONLY, 0600);
		if (fd >= 0)
			close(fd);
	}
	for (int pass = 0; pass < 3; pass++) {
		struct stat st;
		for (int k = 0; k < 60; k++) {
			snprintf(f, sizeof f, "%s/file-with-a-longish-name-%04d", d, k);
			stat(f, &st);
		}
		snprintf(f, sizeof f, "%s/does-not-exist-%d", d, pass); /* a negative lookup */
		stat(f, &st);
	}
	DIR *dp = opendir(d);
	if (dp) {
		while (readdir(dp))
			;
		rewinddir(dp);
		readdir(dp);
		closedir(dp);
	}
	for (int k = 0; k < 60; k++) {
		snprintf(f, sizeof f, "%s/file-with-a-longish-name-%04d", d, k);
		unlink(f);
	}
	return rmdir(d);
}

static int w_sysv(int i)
{
	int id = shmget(IPC_PRIVATE, 1u << 20, IPC_CREAT | 0600);
	if (id < 0)
		return 1;
	char *m = shmat(id, 0, 0);
	if (m == (void *)-1)
		return 1;
	memset(m, 1, 1u << 20);
	shmdt(m);
	m = shmat(id, 0, 0);
	shmctl(id, IPC_RMID, 0);
	memset(m, 2, 1u << 18); /* removed while attached: freed at exit */
	int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
	if (q < 0)
		return 1;
	struct { long t; char d[64]; } msg = { 1, "hello" };
	for (int k = 0; k < 10; k++)
		msgsnd(q, &msg, sizeof msg.d, IPC_NOWAIT);
	msgrcv(q, &msg, sizeof msg.d, 0, IPC_NOWAIT);
	msgctl(q, IPC_RMID, 0);
	int s = semget(IPC_PRIVATE, 4, IPC_CREAT | 0600);
	if (s < 0)
		return 1;
	struct sembuf op = { 0, 1, 0 };
	semop(s, &op, 1);
	semctl(s, 0, IPC_RMID);
	return 0;
}

/* A workload's own failure, with the reason. */
#define FAILED(what) \
	do { \
		fprintf(stderr, "leak-smoke: %s: %s\n", what, strerror(errno)); \
		return 1; \
	} while (0)

static int w_posix_ipc(int i)
{
	struct mq_attr at = { .mq_maxmsg = 8, .mq_msgsize = 64 };
	mqd_t q = mq_open("/leakq", O_CREAT | O_RDWR, 0600, &at);
	if (q == (mqd_t)-1)
		FAILED("mq_open");
	for (int k = 0; k < 8; k++)
		mq_send(q, "hello", 6, k);
	mq_close(q);
	mq_unlink("/leakq");
	/* sem_open needs /dev/shm (a tmpfs from /etc/fstab), which this test's kernel doesn't mount */
	return 0;
}

static int w_pty(int i)
{
	for (int k = 0; k < 3; k++) {
		int m = posix_openpt(O_RDWR | O_NOCTTY);
		if (m < 0)
			return 1;
		grantpt(m);
		unlockpt(m);
		char *sn = ptsname(m);
		int s = sn ? open(sn, O_RDWR | O_NOCTTY) : -1;
		if (s < 0)
			return 1;
		write(m, "echo\n", 5);
		write(s, "out\n", 4);
		if (k < 2) {
			close(s);
			close(m);
		} /* the last pair stays open to exit */
	}
	return 0;
}

/* A child that dies by a signal, with and without a core file. */
static int crash_kind(int k)
{
	pid_t p = fork();
	if (p == 0) {
		struct rlimit rl = { 0, 0 };
		if (k & 1) {
			rl.rlim_cur = rl.rlim_max = 1u << 24;
			chdir(dir);
		}
		setrlimit(RLIMIT_CORE, &rl);
		signal(SIGSEGV, SIG_DFL);
		if (k & 2)
			abort();
		*(volatile int *)8 = 1;
		_exit(0);
	}
	int st;
	waitpid(p, &st, 0);
	if (!WIFSIGNALED(st))
		return 1;
	char core[200];
	const char *fmt[] = { "%s/core", "%s/leak-smoke.core", NULL };
	for (int f = 0; fmt[f]; f++) {
		snprintf(core, sizeof core, fmt[f], dir);
		unlink(core);
	}
	snprintf(core, sizeof core, "%s/core.%d", dir, (int)p);
	unlink(core);
	snprintf(core, sizeof core, "%s/leak-smoke.%d.core", dir, (int)p);
	unlink(core);
	return 0;
}

static int w_crash(int i)
{
	for (int k = 0; k < 4; k++)
		if (crash_kind(k))
			return 1;
	return 0;
}

static int w_crash0(int i) { return crash_kind(0); }
static int w_crash1(int i) { return crash_kind(1); }
static int w_crash2(int i) { return crash_kind(2); }
static int w_crash3(int i) { return crash_kind(3); }

/* SIGKILL in a state a process can be blocked in the kernel. */
static int kill_kind(int kind)
{
	int pp[2], go[2];
	if (pipe(pp) || pipe(go))
		return 1;
	pid_t p = fork();
	if (p < 0)
		return 1;
	if (p == 0) {
		setpgid(0, 0); /* so the grandchild of kind 6 goes with it */
		close(go[0]);
		char c = 1;
		write(go[1], &c, 1); /* about to block */
		switch (kind) {
		case 0: read(pp[0], &c, 1); break;
		case 1: pause(); break;
		case 2: {
			sigset_t m;
			sigemptyset(&m);
			sigsuspend(&m);
			break;
		}
		case 3: {
			struct pollfd pf = { pp[0], POLLIN, 0 };
			poll(&pf, 1, -1);
			break;
		}
		case 4: sleep(100); break;
		case 5: {
			fd_set r;
			FD_ZERO(&r);
			FD_SET(pp[0], &r);
			select(pp[0] + 1, &r, 0, 0, 0);
			break;
		}
		case 6: {
			pid_t g = fork();
			if (g == 0) {
				pause();
				_exit(0);
			}
			waitpid(g, 0, 0);
			break;
		}
		case 7: {
			int l = socket(AF_UNIX, SOCK_STREAM, 0);
			struct sockaddr_un sun = { .sun_family = AF_UNIX };
			snprintf(sun.sun_path, sizeof sun.sun_path, "%s/kb.%d", dir, (int)getpid());
			bind(l, (void *)&sun, sizeof sun);
			listen(l, 1);
			accept(l, 0, 0);
			break;
		}
		}
		_exit(0);
	}
	char c;
	read(go[0], &c, 1);
	msleep(10);
	setpgid(p, p);
	kill(-p, SIGKILL);
	int st;
	waitpid(p, &st, 0);
	close(pp[0]);
	close(pp[1]);
	close(go[0]);
	close(go[1]);
	char sp[200];
	snprintf(sp, sizeof sp, "%s/kb.%d", dir, (int)p);
	unlink(sp);
	return 0;
}

static int w_kill_blocked(int i)
{
	for (int kind = 0; kind < 8; kind++)
		if (kill_kind(kind))
			return 1;
	return 0;
}

#define KILL_KIND(n) static int w_kill##n(int i) { return kill_kind(n); }
KILL_KIND(0) KILL_KIND(1) KILL_KIND(2) KILL_KIND(3) KILL_KIND(4) KILL_KIND(5) KILL_KIND(6) KILL_KIND(7)

static int w_orphan(int i)
{
	for (int k = 0; k < 3; k++) {
		pid_t p = fork();
		if (p == 0) {
			pid_t g = fork();
			if (g == 0) {
				msleep(30);
				_exit(0);
			}
			_exit(0); /* the grandchild is reparented, and reaped by pid 1 */
		}
		if (reap(p))
			return 1;
	}
	msleep(100);
	return 0;
}

static void tick(int s)
{
	hits++;
}

static int w_timers(int i)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = tick;
	sigaction(SIGALRM, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);
	struct itimerval it = { { 0, 2000 }, { 0, 2000 } };
	setitimer(ITIMER_REAL, &it, NULL);
	msleep(30);
	timer_t t1, t2;
	struct sigevent ev = { 0 };
	ev.sigev_notify = SIGEV_SIGNAL;
	ev.sigev_signo = SIGUSR1;
	if (timer_create(CLOCK_MONOTONIC, &ev, &t1) || timer_create(CLOCK_REALTIME, &ev, &t2))
		return 1;
	struct itimerspec its = { { 0, 3000000 }, { 0, 3000000 } };
	timer_settime(t1, 0, &its, 0);
	timer_settime(t2, 0, &its, 0);
	msleep(20);
	timer_delete(t1); /* t2 stays armed at exit */
	return 0;
}

static int w_fd_hog(int i)
{
	int last = -1;
	for (int k = 0; k < 200; k++) {
		int fd = open("/dev/null", O_RDWR | (k & 1 ? O_CLOEXEC : 0));
		if (fd < 0)
			return 1;
		last = fd;
	}
	dup2(last, 500);
	fcntl(last, F_DUPFD, 600);
	char *argv[] = { "true", NULL };
	return exec_wait("/bin/true", argv, 0); /* the descriptors are inherited, then closed */
}

static void alarm_nop(int s)
{
}

static int w_blocking(int i)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = alarm_nop;
	sigaction(SIGALRM, &sa, NULL);
	struct itimerval it = { { 0, 3000 }, { 0, 3000 } };
	setitimer(ITIMER_REAL, &it, NULL);
	int pp[2];
	if (pipe(pp))
		return 1;
	for (int k = 0; k < 20; k++) {
		char c;
		struct pollfd pf = { pp[0], POLLIN, 0 };
		poll(&pf, 1, 20);
		fd_set r;
		FD_ZERO(&r);
		FD_SET(pp[0], &r);
		struct timeval tv = { 0, 20000 };
		select(pp[0] + 1, &r, 0, 0, &tv);
		msleep(5);
		fcntl(pp[0], F_SETFL, O_NONBLOCK);
		read(pp[0], &c, 1);
		fcntl(pp[0], F_SETFL, 0);
	}
	return 0;
}

static int w_proc(int i)
{
	char buf[65536];
	const char *files[] = { "/proc/self/stat", "/proc/self/status", "/proc/self/maps",
		"/proc/self/map", "/proc/meminfo", "/proc/self/cmdline", "/proc/self/environ", NULL };
	for (int k = 0; files[k]; k++) {
		int fd = open(files[k], O_RDONLY);
		if (fd >= 0) {
			while (read(fd, buf, sizeof buf) > 0)
				;
			close(fd);
		}
	}
	pid_t p = fork();
	if (p == 0) {
		msleep(50);
		_exit(0);
	}
	snprintf(buf, sizeof buf, "/proc/%d/stat", (int)p);
	int fd = open(buf, O_RDONLY); /* held open across the process's exit and reaping */
	char c[256];
	if (fd >= 0)
		read(fd, c, sizeof c);
	if (reap(p))
		return 1;
	if (fd >= 0)
		read(fd, c, sizeof c);
	size_t len = sizeof buf;
	sysctlbyname("kern.msgbuf", buf, &len, 0, 0);
	len = sizeof buf;
	sysctlbyname("vm.pagecache.list", buf, &len, 0, 0);
	len = sizeof buf;
	sysctlbyname("debug.syscall.stats", buf, &len, 0, 0);
	return 0;
}

static int deep(int n)
{
	volatile char pad[4096];
	pad[0] = (char)n;
	return n ? deep(n - 1) + pad[0] : 0;
}

static int w_stack(int i)
{
	deep(700); /* ~3 MiB of stack, grown on demand */
	return 0;
}

/* musl's sbrk and brk refuse to move the break, so the system call itself. */
static long kbrk(unsigned long addr)
{
	return syscall(SYS_brk, addr);
}

static int w_brk(int i)
{
	long cur = kbrk(0);
	if (cur < 0)
		FAILED("brk(0)");
	if (kbrk(cur + (256 << 10)) != cur + (256 << 10))
		FAILED("brk up");
	memset((char *)cur, 1, 256 << 10);
	if (kbrk(cur + (128 << 10)) != cur + (128 << 10))
		FAILED("brk down");
	if (kbrk(cur + (640 << 10)) != cur + (640 << 10))
		FAILED("brk up again");
	memset((char *)cur, 1, 640 << 10);
	return 0; /* the break is left raised for exit */
}

static int w_wait_stop(int i)
{
	pid_t p = fork();
	if (p == 0) {
		for (;;)
			pause();
	}
	int st;
	kill(p, SIGSTOP);
	waitpid(p, &st, WUNTRACED);
	kill(p, SIGCONT);
	waitpid(p, &st, WCONTINUED | WNOHANG);
	kill(p, SIGTERM);
	waitpid(p, &st, 0);
	return !WIFSIGNALED(st);
}

static int w_locks(int i)
{
	char *p = path_of("locks");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 100 };
	fcntl(fd, F_SETLK, &fl);
	fl.l_start = 200;
	fcntl(fd, F_SETLK, &fl);
	flock(fd, LOCK_EX);
	pid_t w = fork();
	if (w == 0) {
		int f2 = open(p, O_RDWR);
		flock(f2, LOCK_EX); /* waits for the parent */
		_exit(0);
	}
	msleep(10);
	kill(w, SIGKILL); /* a waiter killed on the lock */
	waitpid(w, 0, 0);
	unlink(p); /* the locks go with the process; the file is already gone */
	return 0;
}

static int w_dev(int i)
{
	const char *devs[] = { "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty",
		"/dev/console", NULL };
	char b[256];
	for (int k = 0; devs[k]; k++) {
		int fd = open(devs[k], O_RDWR | O_NONBLOCK | O_NOCTTY);
		if (fd < 0)
			continue;
		if (k < 4) {
			read(fd, b, sizeof b);
			if (k == 0)
				write(fd, b, sizeof b);
		}
		close(fd);
	}
	getrandom(b, sizeof b, 0);
	return 0;
}

/* ---- TCP in pieces ------------------------------------------------------------------------ */

static int tcp_listener(struct sockaddr_in *sin, int *l)
{
	socklen_t sl = sizeof *sin;
	memset(sin, 0, sizeof *sin);
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	*l = socket(AF_INET, SOCK_STREAM, 0);
	if (*l < 0 || bind(*l, (void *)sin, sizeof *sin) || listen(*l, 8) || getsockname(*l, (void *)sin, &sl))
		return 1;
	return 0;
}

static int m_tcp_socket(int i)
{
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return 1;
	return close(s);
}

static int m_tcp_listen_close(int i)
{
	struct sockaddr_in sin;
	int l;
	if (tcp_listener(&sin, &l))
		return 1;
	return close(l);
}

static int m_tcp_connect_close_both(int i)
{
	struct sockaddr_in sin;
	int l;
	if (tcp_listener(&sin, &l))
		return 1;
	int c = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(c, (void *)&sin, sizeof sin))
		return 1;
	int a = accept(l, 0, 0);
	if (a < 0)
		return 1;
	close(a);
	close(c);
	close(l);
	return 0;
}

static int m_tcp_data(int i)
{
	struct sockaddr_in sin;
	int l;
	char b[2000];
	memset(b, 1, sizeof b);
	if (tcp_listener(&sin, &l))
		return 1;
	int c = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(c, (void *)&sin, sizeof sin))
		return 1;
	int a = accept(l, 0, 0);
	if (a < 0)
		return 1;
	write(c, b, sizeof b);
	read(a, b, sizeof b);
	close(a);
	close(c);
	close(l);
	return 0;
}

static int m_tcp_linger_reset(int i)
{
	struct sockaddr_in sin;
	int l;
	if (tcp_listener(&sin, &l))
		return 1;
	int c = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(c, (void *)&sin, sizeof sin))
		return 1;
	int a = accept(l, 0, 0);
	if (a < 0)
		return 1;
	struct linger lg = { 1, 0 };
	setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
	close(c);
	close(a);
	close(l);
	return 0;
}

static int m_tcp_unaccepted(int i)
{
	struct sockaddr_in sin;
	int l;
	if (tcp_listener(&sin, &l))
		return 1;
	int c = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(c, (void *)&sin, sizeof sin))
		return 1;
	close(l); /* c is in the queue */
	return 0; /* c is left open to exit */
}

static int m_tcp_exit_open(int i) /* connected sockets left open when the process exits */
{
	struct sockaddr_in sin;
	int l;
	if (tcp_listener(&sin, &l))
		return 1;
	int c = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(c, (void *)&sin, sizeof sin))
		return 1;
	int a = accept(l, 0, 0);
	return a < 0;
}

/* ---- micro workloads: one operation each, to find which one leaks ------------------------- */

static int m_creat(int i)
{
	char *p = path_of("m");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	close(fd);
	return unlink(p);
}

static int m_open_existing(int i)
{
	int fd = open("/etc/passwd", O_RDONLY);
	if (fd < 0)
		return 1;
	return close(fd);
}

static int m_open_existing_trunc(int i)
{
	int fd = open("/tmp/leak-smoke/persist", O_WRONLY | O_TRUNC);
	if (fd < 0)
		return 1;
	return close(fd);
}

static int m_open_existing_write(int i)
{
	char buf[8192];
	memset(buf, 1, sizeof buf);
	int fd = open("/tmp/leak-smoke/persist", O_WRONLY | O_TRUNC);
	if (fd < 0)
		return 1;
	write(fd, buf, sizeof buf);
	return close(fd);
}

static int m_creat_excl_fail(int i)
{
	int fd = open("/tmp/leak-smoke/persist", O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd >= 0)
		return 1; /* it exists: this must fail */
	return 0;
}

static int m_mkfifo(int i)
{
	char *p = path_of("mf");
	if (mkfifo(p, 0600))
		return 1;
	return unlink(p);
}

static int m_creat_long_name(int i)
{
	char p[200];
	snprintf(p, sizeof p, "%s/a-name-well-over-sixteen-bytes-long-%d", dir, (int)getpid());
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	close(fd);
	return unlink(p);
}

static int m_unlink_open(int i)
{
	char *p = path_of("m");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || unlink(p))
		return 1;
	return close(fd);
}

static int m_unlink_open_exit(int i) /* unlinked, still open when the process exits */
{
	char *p = path_of("m");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || unlink(p))
		return 1;
	return 0;
}

static int m_write(int i)
{
	char *p = path_of("m");
	char buf[8192];
	memset(buf, 1, sizeof buf);
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	write(fd, buf, sizeof buf);
	close(fd);
	return unlink(p);
}

static int m_mkdir(int i)
{
	char *p = path_of("md");
	if (mkdir(p, 0700))
		return 1;
	return rmdir(p);
}

static int m_symlink(int i)
{
	char *p = path_of("ms");
	if (symlink("/etc/passwd", p))
		return 1;
	char t[64];
	readlink(p, t, sizeof t);
	return unlink(p);
}

static int m_rename(int i)
{
	char *a = path_of("ma"), *b = path_of("mb");
	int fd = open(a, O_CREAT | O_RDWR, 0600);
	if (fd < 0)
		return 1;
	close(fd);
	if (rename(a, b))
		return 1;
	return unlink(b);
}

static int m_link(int i)
{
	char *a = path_of("ma"), *b = path_of("mb");
	int fd = open(a, O_CREAT | O_RDWR, 0600);
	if (fd < 0)
		return 1;
	close(fd);
	if (link(a, b))
		return 1;
	unlink(a);
	return unlink(b);
}

static int m_stat_missing(int i)
{
	struct stat st;
	char p[160];
	for (int k = 0; k < 40; k++) { /* more than the name cache holds, so it saturates in the warm-up */
		snprintf(p, sizeof p, "%s/nothing.%d.%d", dir, (int)getpid(), k);
		stat(p, &st);
	}
	return 0;
}

static int m_unlink_missing(int i)
{
	char p[160];
	snprintf(p, sizeof p, "%s/nothing.%d", dir, (int)getpid());
	unlink(p);
	return 0;
}

static int m_exec_enoent(int i)
{
	char *argv[] = { "x", NULL }, *envp[] = { NULL };
	execve("/nonexistent", argv, envp);
	return 0;
}

static int m_exec_dir(int i)
{
	char *argv[] = { "x", NULL }, *envp[] = { NULL };
	execve("/tmp", argv, envp);
	return 0;
}

static int m_exec_noexec(int i)
{
	char *argv[] = { "x", NULL }, *envp[] = { NULL };
	execve("/etc/passwd", argv, envp);
	return 0;
}

static int m_exec_text(int i)
{
	char *p = path_of("m");
	char *argv[] = { "x", NULL }, *envp[] = { NULL };
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755);
	write(fd, "hello\n", 6);
	close(fd);
	execve(p, argv, envp);
	return unlink(p);
}

static int m_exec_badelf(int i)
{
	char *p = path_of("m");
	char *argv[] = { "x", NULL }, *envp[] = { NULL };
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755);
	unsigned char hdr[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
	hdr[16] = 2;
	hdr[18] = 62;
	hdr[32] = 64;
	hdr[54] = 56;
	hdr[56] = 4;
	write(fd, hdr, sizeof hdr);
	close(fd);
	execve(p, argv, envp);
	return unlink(p);
}

static int m_exec_badinterp(int i)
{
	char *p = path_of("m");
	char *argv[] = { "x", NULL }, *envp[] = { NULL };
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755);
	write(fd, "#!/nonexistent/interp\n", 22);
	close(fd);
	execve(p, argv, envp);
	return unlink(p);
}

/*
 * A fuzzed ELF: a real executable with a few header fields (or bytes anywhere) changed, then
 * exec'd. The kernel must refuse or run it, never panic, hang or lose memory. Deterministic: the
 * generator is seeded from the run number, so a failure repeats. Each exec happens in a child that
 * is killed by SIGALRM after a second if the mutated program spins.
 */
static unsigned long long fz_state;

static unsigned long long fz_next(void)
{
	fz_state ^= fz_state << 13;
	fz_state ^= fz_state >> 7;
	fz_state ^= fz_state << 17;
	return fz_state;
}

static unsigned long fz_free(void)
{
	return get_quiet("vm.stats.vm.v_free_count");
}

static int m_exec_mutated(int i)
{
	static const char *const seeds[] = { "/bin/true", "/usr/bin/id", "/bin/echo" };
	static const unsigned long long odd[] = { 0, 1, 0x1000, 0xfff, 0x7fffffffffffffffULL, 0x8000000000000000ULL,
		0xffffffffffffffffULL, 0xffffffff, 0x100000000ULL, 0x00007ffffffff000ULL, 0x0000800000000000ULL };
	static unsigned char orig[1 << 20], img[1 << 20];
	char p[160];
	for (int k = 0; k < 8; k++) {
		fz_state = 0x9e3779b97f4a7c15ULL ^ ((unsigned long long)(i * 8 + k + 1) * 0x2545f4914f6cdd1dULL);
		int which = (int)(fz_next() % 3);
		int in = open(seeds[which], O_RDONLY);
		if (in < 0)
			continue;
		ssize_t n = read(in, orig, sizeof orig);
		close(in);
		if (n < 64)
			continue;
		/* One persistent copy per seed, patched in place and put back, so the buffer cache holds the
		 * same blocks every time: rewriting 300 KB per exec would only measure that cache filling. */
		snprintf(p, sizeof p, "%s/fz.%d", dir, which);
		struct stat st;
		int fd = open(p, O_RDWR);
		char same = 0;
		if (fd >= 0 && fstat(fd, &st) == 0 && st.st_size == n) {
			static unsigned char cur[1 << 20];
			same = pread(fd, cur, n, 0) == n && memcmp(cur, orig, n) == 0;
		}
		if (!same) {
			if (fd >= 0)
				close(fd);
			fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0755);
			if (fd < 0 || write(fd, orig, n) != n)
				return 1;
		}
		memcpy(img, orig, n);
		int edits = 1 + (int)(fz_next() % 4);
		char desc[160];
		int dl = 0;
		desc[0] = 0;
		for (int e = 0; e < edits; e++) {
			size_t at;
			if (fz_next() % 10 < 7)
				at = fz_next() % (n < 700 ? (size_t)n : 700); /* headers */
			else
				at = fz_next() % (size_t)n;
			switch (fz_next() % 4) {
			case 0:
				img[at] ^= 1 << (fz_next() % 8);
				break;
			case 1:
				img[at] = (unsigned char)fz_next();
				break;
			default: {
				unsigned long long v = odd[fz_next() % (sizeof odd / sizeof odd[0])];
				size_t w = (fz_next() & 1) ? 8 : 4;
				at &= ~(w - 1);
				if (at + w <= (size_t)n)
					memcpy(img + at, &v, w); /* little-endian */
				dl += snprintf(desc + dl, sizeof desc - dl, " @%zx=%llx/%zu", at, v, w);
			}
			}
		}
		size_t len = (size_t)n;
		if (fz_next() % 5 == 0)
			len = 1 + fz_next() % (size_t)n;
		/* Patch what differs. */
		for (size_t a = 0; a < len; a++)
			if (img[a] != orig[a])
				pwrite(fd, &img[a], 1, a);
		if (len != (size_t)n)
			ftruncate(fd, len);
		close(fd);
		/* Twice: the first run fills the caches this image needs, so frames the second one loses are
		 * a leak, and the trace names the mutation. */
		for (int pass = 0; pass < 2; pass++) {
			unsigned long before = fz_free();
			pid_t c = fork();
			if (c == 0) {
				char *argv[] = { "x", NULL }, *envp[] = { NULL };
				alarm(1);
				execve(p, argv, envp);
				_exit(0);
			}
			if (c > 0)
				waitpid(c, NULL, 0);
			unsigned long after = fz_free();
			if (pass == 1 && after + 8 < before)
				printf("leak-smoke: fz: run %d.%d (%s) lost %lu frames; len %zu edits:%s\n", i, k, seeds[which],
				       before - after, len, desc);
		}
		/* Put it back. */
		fd = open(p, O_RDWR);
		if (fd < 0)
			return 1;
		if (len != (size_t)n) {
			ftruncate(fd, n);
			pwrite(fd, orig + len, n - len, len);
		}
		for (size_t a = 0; a < len; a++)
			if (img[a] != orig[a])
				pwrite(fd, &orig[a], 1, a);
		close(fd);
	}
	return 0;
}

static int m_exec_e2big(int i)
{
	size_t big = 3u << 20;
	char *envp[] = { NULL };
	char *arg = malloc(big);
	if (!arg)
		return 1;
	memset(arg, 'a', big - 1);
	arg[big - 1] = 0;
	char *bigv[] = { "true", arg, NULL };
	execve("/bin/true", bigv, envp);
	return 0;
}

static int m_exit_alarm(int i)
{
	alarm(60); /* pending at exit (run_child sets one too) */
	return 0;
}

static void *thr_sleep(void *a)
{
	sleep(100);
	return 0;
}

static int m_thread_blocked_sleep(int i)
{
	pthread_t t[4];
	for (int k = 0; k < 4; k++)
		if (pthread_create(&t[k], 0, thr_sleep, 0))
			return 1;
	msleep(5);
	return 0;
}

static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cnd = PTHREAD_COND_INITIALIZER;

static void *thr_cond(void *a)
{
	pthread_mutex_lock(&mtx);
	pthread_cond_wait(&cnd, &mtx);
	return 0;
}

static int m_thread_blocked_futex(int i)
{
	pthread_t t[4];
	for (int k = 0; k < 4; k++)
		if (pthread_create(&t[k], 0, thr_cond, 0))
			return 1;
	msleep(5);
	return 0;
}

static int m_thread_running_exit(int i) /* threads running, not blocked, when the group exits */
{
	pthread_t t[4];
	for (int k = 0; k < 4; k++)
		if (pthread_create(&t[k], 0, thr_sleep, 0))
			return 1;
	return 0;
}

static int m_pty_open_close(int i)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	if (m < 0)
		return 1;
	grantpt(m);
	unlockpt(m);
	char *sn = ptsname(m);
	int s = sn ? open(sn, O_RDWR | O_NOCTTY) : -1;
	if (s < 0)
		return 1;
	close(s);
	close(m);
	return 0;
}

static int m_pty_open_exit(int i)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	if (m < 0)
		return 1;
	grantpt(m);
	unlockpt(m);
	char *sn = ptsname(m);
	int s = sn ? open(sn, O_RDWR | O_NOCTTY) : -1;
	return s < 0;
}

static int m_proc_self(int i)
{
	char buf[4096];
	int fd = open("/proc/self/stat", O_RDONLY);
	if (fd < 0)
		return 1;
	read(fd, buf, sizeof buf);
	close(fd);
	return 0;
}

static int m_proc_other_pid(int i)
{
	char buf[256], p[64];
	pid_t c = fork();
	if (c == 0) {
		msleep(30);
		_exit(0);
	}
	snprintf(p, sizeof p, "/proc/%d/stat", (int)c);
	int fd = open(p, O_RDONLY);
	if (fd >= 0) {
		read(fd, buf, sizeof buf);
		close(fd);
	}
	return reap(c);
}

static int m_proc_other_open_across_exit(int i)
{
	char buf[256], p[64];
	pid_t c = fork();
	if (c == 0) {
		msleep(30);
		_exit(0);
	}
	snprintf(p, sizeof p, "/proc/%d/stat", (int)c);
	int fd = open(p, O_RDONLY);
	if (reap(c))
		return 1;
	if (fd >= 0) {
		read(fd, buf, sizeof buf);
		close(fd);
	}
	return 0;
}

static int m_sysctl_read(int i)
{
	char buf[65536];
	size_t len = sizeof buf;
	sysctlbyname("kern.msgbuf", buf, &len, 0, 0);
	len = sizeof buf;
	sysctlbyname("vm.pagecache.list", buf, &len, 0, 0);
	len = sizeof buf;
	sysctlbyname("debug.syscall.stats", buf, &len, 0, 0);
	return 0;
}

static int m_flock_wait_kill(int i)
{
	char *p = path_of("locks");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	flock(fd, LOCK_EX);
	pid_t w = fork();
	if (w == 0) {
		int f2 = open(p, O_RDWR);
		flock(f2, LOCK_EX);
		_exit(0);
	}
	msleep(10);
	kill(w, SIGKILL);
	waitpid(w, 0, 0);
	close(fd);
	return unlink(p);
}

static int m_fcntl_locks(int i)
{
	char *p = path_of("locks");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 100 };
	fcntl(fd, F_SETLK, &fl);
	fl.l_start = 200;
	fcntl(fd, F_SETLK, &fl);
	close(fd);
	return unlink(p);
}

static int m_flock_unlinked_exit(int i)
{
	char *p = path_of("locks");
	int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	flock(fd, LOCK_EX);
	unlink(p);
	return 0; /* exits holding a lock on a file with no name */
}

struct work {
	const char *name;
	work_fn fn;
	int iters;
};

static const struct work works[] = {
	{ "fork", w_fork, 30 },
	{ "forkcow", w_forkcow, 20 },
	{ "exec-static", w_exec_static, 20 },
	{ "exec-dynamic", w_exec_dynamic, 15 },
	{ "exec-fail", w_exec_fail, 20 },
	{ "exec-rewritten", w_exec_rewritten, 10 },
	{ "vfork", w_vfork, 20 },
	{ "mmap-anon", w_mmap_anon, 20 },
	{ "mmap-shared-anon", w_mmap_shared_anon, 20 },
	{ "mmap-file-shared", w_mmap_file_shared, 20 },
	{ "mmap-file-unmapped", w_mmap_file_shared_unmapped, 20 },
	{ "mmap-file-private", w_mmap_file_private, 20 },
	{ "pagecache", w_pagecache, 15 },
	{ "sigjmp", w_sigjmp, 20 },
	{ "sigjmp-spin", w_sigjmp_spin, 6 },
	{ "signals", w_signals, 20 },
	{ "thread", w_thread, 15 },
	{ "thread-exit-group", w_thread_exit_group, 15 },
	{ "pipe", w_pipe, 20 },
	{ "scm-rights", w_scm_rights, 20 },
	{ "unix", w_unix, 20 },
	{ "tcp", w_tcp, 40 },
	{ "udp", w_udp, 20 },
	{ "files", w_files, 15 },
	{ "dirs", w_dirs, 30 },
	{ "sysv", w_sysv, 20 },
	{ "posix-ipc", w_posix_ipc, 20 },
	{ "pty", w_pty, 15 },
	{ "crash", w_crash, 8 },
	{ "kill-blocked", w_kill_blocked, 6 },
	{ "orphan", w_orphan, 8 },
	{ "timers", w_timers, 15 },
	{ "fd-hog", w_fd_hog, 15 },
	{ "blocking", w_blocking, 10 },
	{ "proc", w_proc, 60 },
	{ "stack", w_stack, 15 },
	{ "brk", w_brk, 15 },
	{ "wait-stop", w_wait_stop, 15 },
	{ "locks", w_locks, 15 },
	{ "dev", w_dev, 20 },
	/* one operation each */
	{ "m-creat", m_creat, 30 },
	{ "m-tcp-socket", m_tcp_socket, 40 },
	{ "m-tcp-listen-close", m_tcp_listen_close, 40 },
	{ "m-tcp-connect-close-both", m_tcp_connect_close_both, 40 },
	{ "m-tcp-data", m_tcp_data, 40 },
	{ "m-tcp-linger-reset", m_tcp_linger_reset, 40 },
	{ "m-tcp-unaccepted", m_tcp_unaccepted, 40 },
	{ "m-tcp-exit-open", m_tcp_exit_open, 40 },
	{ "m-open-existing", m_open_existing, 30 },
	{ "m-open-existing-trunc", m_open_existing_trunc, 30 },
	{ "m-open-existing-write", m_open_existing_write, 30 },
	{ "m-creat-excl-fail", m_creat_excl_fail, 30 },
	{ "m-mkfifo", m_mkfifo, 30 },
	{ "m-creat-long-name", m_creat_long_name, 30 },
	{ "m-unlink-open", m_unlink_open, 30 },
	{ "m-unlink-open-exit", m_unlink_open_exit, 30 },
	{ "m-write", m_write, 30 },
	{ "m-mkdir", m_mkdir, 30 },
	{ "m-symlink", m_symlink, 30 },
	{ "m-rename", m_rename, 30 },
	{ "m-link", m_link, 30 },
	{ "m-stat-missing", m_stat_missing, 30 },
	{ "m-unlink-missing", m_unlink_missing, 30 },
	{ "m-exec-enoent", m_exec_enoent, 30 },
	{ "m-exec-dir", m_exec_dir, 30 },
	{ "m-exec-noexec", m_exec_noexec, 30 },
	{ "m-exec-text", m_exec_text, 30 },
	{ "m-exec-badelf", m_exec_badelf, 30 },
	{ "m-exec-badinterp", m_exec_badinterp, 30 },
	{ "m-exec-mutated", m_exec_mutated, 40 },
	{ "m-exec-e2big", m_exec_e2big, 30 },
	{ "m-exit-alarm", m_exit_alarm, 30 },
	{ "m-thread-blocked-sleep", m_thread_blocked_sleep, 20 },
	{ "m-thread-blocked-futex", m_thread_blocked_futex, 20 },
	{ "m-thread-running-exit", m_thread_running_exit, 20 },
	{ "m-pty-open-close", m_pty_open_close, 20 },
	{ "m-pty-open-exit", m_pty_open_exit, 20 },
	{ "m-proc-self", m_proc_self, 30 },
	{ "m-proc-other-pid", m_proc_other_pid, 20 },
	{ "m-proc-other-open-across-exit", m_proc_other_open_across_exit, 20 },
	{ "m-sysctl-read", m_sysctl_read, 30 },
	{ "m-flock-wait-kill", m_flock_wait_kill, 20 },
	{ "m-fcntl-locks", m_fcntl_locks, 30 },
	{ "m-flock-unlinked-exit", m_flock_unlinked_exit, 30 },
	{ "m-crash-segv", w_crash0, 20 },
	{ "m-crash-segv-core", w_crash1, 20 },
	{ "m-crash-abort", w_crash2, 20 },
	{ "m-crash-abort-core", w_crash3, 20 },
	{ "m-kill-read", w_kill0, 20 },
	{ "m-kill-pause", w_kill1, 20 },
	{ "m-kill-sigsuspend", w_kill2, 20 },
	{ "m-kill-poll", w_kill3, 20 },
	{ "m-kill-sleep", w_kill4, 20 },
	{ "m-kill-select", w_kill5, 20 },
	{ "m-kill-wait", w_kill6, 20 },
	{ "m-kill-accept", w_kill7, 20 },
};

/* ---- the verdict -------------------------------------------------------------------------- */

static long d(unsigned long after, unsigned long before)
{
	return (long)after - (long)before;
}

/* Three windows of runs. A bounded cache stops growing once it is full; a leak grows in every
 * window. Heap use moves by whole tree nodes, so it counts only if it grew in all three; the exact
 * counts (frames, vnodes, files, processes, threads) count if the last window grew them. A workload
 * that churns many names (`proc`, `dirs`) needs windows long enough to fill the caches it fills. */
static int run_window(const struct work *w, int first, int n, const char *which)
{
	for (int k = 0; k < n; k++)
		if (run_child(w->fn, first + k)) {
			printf("leak-smoke: FAIL: %s: the workload failed (%s window, run %d)\n", w->name, which, k);
			return 2;
		}
	return 0;
}

static int check(const struct work *w)
{
	int iters = w->iters;
	const char *e = getenv("LEAK_ITERS");
	if (e && atoi(e) > 0)
		iters = atoi(e);
	int n = iters / 3 < 3 ? 3 : iters / 3;
	for (int k = 0; k < 3; k++)
		if (run_child(w->fn, k)) {
			printf("leak-smoke: FAIL: %s: the workload failed (warm-up run %d)\n", w->name, k);
			return 2;
		}
	struct snap a, b, c, f;
	settle(&a);
	if (strcmp(w->name, "tcp") == 0)
		show_tcp("before");
	if (run_window(w, 3, n, "first"))
		return 2;
	settle(&b);
	if (run_window(w, 3 + n, n, "second"))
		return 2;
	settle(&c);
	if (run_window(w, 3 + 2 * n, n, "third"))
		return 2;
	settle(&f);
	if (strcmp(w->name, "tcp") == 0)
		show_tcp("after");

	long heap2 = d(c.heap, b.heap), heap3 = d(f.heap, c.heap), heap1 = d(b.heap, a.heap);
	long frames = -d(f.frames_free, c.frames_free);
	/* The buffer cache is bounded by design and holds frames: what it grew by isn't a leak. */
	long buf_pages = d(f.bufspace, c.bufspace) / 4096;
	if (buf_pages > 0)
		frames = frames > buf_pages ? frames - buf_pages : 0;
	long vnodes = d(f.vnodes, c.vnodes), files = d(f.files, c.files);
	long procs = d(f.procs, c.procs), threads = d(f.threads, c.threads);
	int leak = (heap1 > 0 && heap2 > 0 && heap3 > 0) || frames > 0 || vnodes > 0 || files > 0 || procs > 0 || threads > 0;
	printf("leak-smoke: %s: %s (3x%d runs): heap %+ld %+ld %+ld B per window, frames %+ld, vnodes %+ld, "
	       "files %+ld, procs %+ld, threads %+ld; cache %+ld pages, bufs %+ld B\n",
	       leak ? "LEAK" : "ok", w->name, n, heap1, heap2, heap3, frames, vnodes, files, procs, threads,
	       d(f.cache_pages, c.cache_pages), d(f.bufspace, c.bufspace));
	if (leak)
		printf("leak-smoke:   per run: heap %+ld B, frames %+.2f\n", heap3 / n, (double)frames / n);
	if (leak && heap3 > 0)
		for (size_t m = 0; m < NMOD; m++)
			if (f.mod_bytes[m] != c.mod_bytes[m] || f.mod_allocs[m] != c.mod_allocs[m])
				printf("leak-smoke:   module %s: %+ld B in %+ld allocations\n", modules[m],
				       d(f.mod_bytes[m], c.mod_bytes[m]), d(f.mod_allocs[m], c.mod_allocs[m]));
	return leak;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	mkdir(dir, 0700);
	/* A file that is always there, for the workloads that open one that exists. */
	int pfd = open("/tmp/leak-smoke/persist", O_CREAT | O_RDWR, 0600);
	if (pfd >= 0)
		close(pfd);
	/* A small vnode table, so what the workloads churn through fills it and recycles. */
	unsigned long maxv = 64; /* the least the setter takes */
	sysctlbyname("kern.maxvnodes", 0, 0, &maxv, sizeof maxv);
	/* The same for the device event queue, which nothing here reads: it holds this many, then drops. */
	int devq = 16;
	sysctlbyname("kern.devctl.queue", 0, 0, &devq, sizeof devq);
	if (argc == 2 && strcmp(argv[1], "list") == 0) {
		for (size_t k = 0; k < sizeof works / sizeof works[0]; k++)
			printf("%s\n", works[k].name);
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "snap") == 0) {
		struct snap s;
		snap(&s);
		printf("heap %lu free %lu wired %lu vnodes %lu files %lu procs %lu threads %lu\n", s.heap,
		       s.frames_free, s.frames_wired, s.vnodes, s.files, s.procs, s.threads);
		return 0;
	}
	if (argc != 2) {
		fprintf(stderr, "usage: leak-smoke list | snap | workload\n");
		return 2;
	}
	for (size_t k = 0; k < sizeof works / sizeof works[0]; k++)
		if (strcmp(argv[1], works[k].name) == 0)
			return check(&works[k]);
	fprintf(stderr, "leak-smoke: no workload %s\n", argv[1]);
	return 2;
}
