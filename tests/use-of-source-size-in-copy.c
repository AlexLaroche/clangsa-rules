#include <string.h> /* added for the clang port */

void test_func()
{
	char source[21] = "the character string";
	char dest[12];

	// ok: raptor-use-of-source-size-in-copy
	strncpy(dest, source, sizeof(source) - 1); // there's a bof but we don't control the input
}

// https://raw.githubusercontent.com/illumos/illumos-gate/61aaa916808c601f9ee36d96c05ee9dac211d09e/usr/src/cmd/whodo/whodo.c
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <sys/types.h>
#include <utmpx.h>
#include <sys/utsname.h>
#include <sys/stat.h>
/* #include <sys/mkdev.h> -- Solaris-only, stubbed below for the clang port */
#include <dirent.h>
/* #include <procfs.h>  /proc header file  -- Solaris-only, stubbed below for the clang port */
#include <sys/wait.h>
#include <locale.h>
#include <unistd.h>
#include <limits.h>
/* #include <priv_utils.h> -- Solaris-only, stubbed below for the clang port */

/* stubs added for the clang port (not part of the original semgrep test) */
#include <signal.h>
#include <libintl.h>
#include <stdint.h>
#define PRARGSZ 80
#define PRFNSZ 16
#define PRNODEV ((dev_t)-1)
#define TTYNAME_MAX 128
#define PU_CLEARLIMITSET 1
#define PRIV_PROC_OWNER "proc_owner"
#define PRIV_ON 1
#define PRIV_OFF 0
#define ut_xtime ut_tv.tv_sec
#define ut_name ut_user
struct futmpx { char pad[372]; };
struct psinfo {
	pid_t pr_pid, pr_ppid, pr_pgid;
	dev_t pr_ttydev;
	int pr_nlwp;
	char pr_fname[PRFNSZ];
	char pr_psargs[PRARGSZ];
};
struct pstatus { struct timespec pr_utime, pr_stime, pr_cutime, pr_cstime; };
int __init_suid_priv(int, ...);
int __priv_bracket(int);
void __priv_relinquish(void);
#define UTMPX_FILE "/var/adm/utmpx"
int utmpxname(const char *);
/* rt-thread */
typedef size_t rt_size_t;
typedef uint16_t rt_uint16_t;
#define rt_strlen strlen
#define RT_ASSERT(x) ((void)(x))
#define ROMFS_DIRENT_DIR 1
#define d_namlen d_off
struct romfs_dirent { int type; const char *name; void *data; size_t size; };
struct dfs_vnode { void *data; size_t size; };
struct dfs_file { struct dfs_vnode *vnode; off_t fpos; };
int check_dirent(struct romfs_dirent *);
/* librdkafka */
#define RD_LIST_F_FIXED_SIZE 0x4
typedef struct { void **rl_elems; int rl_cnt; int rl_flags; } rd_list_t;
void rd_list_init_copy(rd_list_t *, rd_list_t *);
void rd_list_copy_preallocated0(rd_list_t *, rd_list_t *);
/* fluent-bit (win32) */
#define MAX_PATH 260
typedef void *HANDLE;
typedef struct { char cFileName[MAX_PATH]; } WIN32_FIND_DATA;
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define FAILED(hr) ((hr) < 0)
struct mk_rconf;
HANDLE FindFirstFileA(const char *, WIN32_FIND_DATA *);
int FindNextFileA(HANDLE, WIN32_FIND_DATA *);
int FindClose(HANDLE);
long StringCchCatA(char *, size_t, const char *);
int mk_rconf_read(struct mk_rconf *, const char *);
extern char *contents;

/*
 * Use the full lengths from utmpx for user and line.
 */
#define NMAX (sizeof(((struct utmpx *)0)->ut_user))
#define LMAX (sizeof(((struct utmpx *)0)->ut_line))

/* Print minimum field widths. */
#define LOGIN_WIDTH 8
#define LINE_WIDTH 8

#define DIV60(t) ((t + 30) / 60) /* x/60 rounded */

#ifdef ERR
#undef ERR
#endif
#define ERR (-1)

#define DEVNAMELEN 14
#define HSIZE 256 /* size of process hash table */
#define PROCDIR "/proc"
#define INITPROCESS (pid_t)1 /* init process pid */
#define NONE 'n'			 /* no state */
#define RUNNING 'r'			 /* runnable process */
#define ZOMBIE 'z'			 /* zombie process */
#define VISITED 'v'			 /* marked node as visited */

static int ndevs;  /* number of configured devices */
static int maxdev; /* slots for configured devices */
#define DNINCR 100
static struct devl
{							/* device list   */
	char dname[DEVNAMELEN]; /* device name   */
	dev_t ddev;				/* device number */
} *devl;

struct uproc
{
	pid_t p_upid;			  /* user process id */
	char p_state;			  /* numeric value of process state */
	dev_t p_ttyd;			  /* controlling tty of process */
	time_t p_time;			  /* ticks of user & system time */
	time_t p_ctime;			  /* ticks of child user & system time */
	int p_igintr;			  /* 1=ignores SIGQUIT and SIGINT */
	char p_comm[PRARGSZ + 1]; /* command */
	char p_args[PRARGSZ + 1]; /* command line arguments */
	struct uproc *p_child,	  /* first child pointer */
		*p_sibling,			  /* sibling pointer */
		*p_pgrplink,		  /* pgrp link */
		*p_link;			  /* hash table chain pointer */
};

/*
 *	define	hash table for struct uproc
 *	Hash function uses process id
 *	and the size of the hash table(HSIZE)
 *	to determine process index into the table.
 */
static struct uproc pr_htbl[HSIZE];

static struct uproc *findhash(pid_t);
static time_t findidle(char *);
static void clnarglist(char *);
static void showproc(struct uproc *);
static void showtotals(struct uproc *);
static void calctotals(struct uproc *);
static char *getty(dev_t);
static void prttime(time_t, int);
static void prtat(time_t *);

static char *prog;
static int header = 1;	/* true if -h flag: don't print heading */
static int lflag = 0;	/* true if -l flag: w command format */
static char *sel_user;	/* login of particular user selected */
static time_t now;		/* current time of day */
static time_t uptime;	/* time of last reboot & elapsed time since */
static int nusers;		/* number of users logged in now */
static time_t idle;		/* number of minutes user is idle */
static time_t jobtime;	/* total cpu time visible */
static char doing[520]; /* process attached to terminal */
static time_t proctime; /* cpu time of process in doing */
static int empty;
static pid_t curpid;

#if SIGQUIT > SIGINT
#define ACTSIZE SIGQUIT
#else
#define ACTSIZE SIGINT
#endif

int main(int argc, char *argv[])
{
	struct utmpx *ut;
	struct utmpx *utmpbegin;
	struct utmpx *utmpend;
	struct utmpx *utp;
	struct tm *tm;
	struct uproc *up, *parent, *pgrp;
	struct psinfo info;
	struct sigaction actinfo[ACTSIZE];
	struct pstatus statinfo;
	size_t size;
	struct stat sbuf;
	struct utsname uts;
	DIR *dirp;
	struct dirent *dp;
	char pname[64];
	char *fname;
	int procfd;
	int i;
	int days, hrs, mins;
	int entries;

	/*
	 * This program needs the proc_owner privilege
	 */
	(void)__init_suid_priv(PU_CLEARLIMITSET, PRIV_PROC_OWNER,
						   (char *)NULL);

	(void)setlocale(LC_ALL, "");
#if !defined(TEXT_DOMAIN)
#define TEXT_DOMAIN "SYS_TEST"
#endif
	(void)textdomain(TEXT_DOMAIN);

	prog = argv[0];

	while (argc > 1)
	{
		if (argv[1][0] == '-')
		{
			for (i = 1; argv[1][i]; i++)
			{
				switch (argv[1][i])
				{

				case 'h':
					header = 0;
					break;

				case 'l':
					lflag++;
					break;

				default:
					(void)printf(gettext(
									 "usage: %s [ -hl ] [ user ]\n"),
								 prog);
					exit(1);
				}
			}
		}
		else
		{
			if (!isalnum(argv[1][0]) || argc > 2)
			{
				(void)printf(gettext(
								 "usage: %s [ -hl ] [ user ]\n"),
							 prog);
				exit(1);
			}
			else
				sel_user = argv[1];
		}
		argc--;
		argv++;
	}

	/*
	 * read the UTMPX_FILE (contains information about
	 * each logged in user)
	 */
	if (stat(UTMPX_FILE, &sbuf) == ERR)
	{
		(void)fprintf(stderr, gettext("%s: stat error of %s: %s\n"),
					  prog, UTMPX_FILE, strerror(errno));
		exit(1);
	}
	entries = sbuf.st_size / sizeof(struct futmpx);
	size = sizeof(struct utmpx) * entries;

	if ((ut = malloc(size)) == NULL)
	{
		(void)fprintf(stderr, gettext("%s: malloc error of %s: %s\n"),
					  prog, UTMPX_FILE, strerror(errno));
		exit(1);
	}

	(void)utmpxname(UTMPX_FILE);

	utmpbegin = ut;
	/* LINTED pointer cast may result in improper alignment */
	utmpend = (struct utmpx *)((char *)utmpbegin + size);

	setutxent();
	while ((ut < utmpend) && ((utp = getutxent()) != NULL))
		(void)memcpy(ut++, utp, sizeof(*ut));
	endutxent();

	(void)time(&now); /* get current time */

	if (header)
	{ /* print a header */
		if (lflag)
		{ /* w command format header */
			prtat(&now);
			for (ut = utmpbegin; ut < utmpend; ut++)
			{
				if (ut->ut_type == USER_PROCESS)
				{
					nusers++;
				}
				else if (ut->ut_type == BOOT_TIME)
				{
					uptime = now - ut->ut_xtime;
					uptime += 30;
					days = uptime / (60 * 60 * 24);
					uptime %= (60 * 60 * 24);
					hrs = uptime / (60 * 60);
					uptime %= (60 * 60);
					mins = uptime / 60;

					(void)printf(dcgettext(NULL,
										   "up %d day(s), %d hr(s), "
										   "%d min(s)",
										   LC_TIME),
								 days, hrs, mins);
				}
			}

			ut = utmpbegin; /* rewind utmp data */
			(void)printf(dcgettext(NULL,
								   "  %d user(s)\n", LC_TIME),
						 nusers);
			(void)printf(dcgettext(NULL, "User     tty      "
										 "login@         idle    JCPU    PCPU what\n",
								   LC_TIME));
		}
		else
		{ /* standard whodo header */
			char date_buf[100];

			/*
			 * print current time and date
			 */
			(void)strftime(date_buf, sizeof(date_buf),
						   "%c", localtime(&now));
			(void)printf("%s\n", date_buf);

			/*
			 * print system name
			 */
			(void)uname(&uts);
			(void)printf("%s\n", uts.nodename);
		}
	}

	/*
	 * loop through /proc, reading info about each process
	 * and build the parent/child tree
	 */
	if (!(dirp = opendir(PROCDIR)))
	{
		(void)fprintf(stderr, gettext("%s: could not open %s: %s\n"),
					  prog, PROCDIR, strerror(errno));
		exit(1);
	}

	while ((dp = readdir(dirp)) != NULL)
	{
		if (dp->d_name[0] == '.')
			continue;
	retry:
		(void)snprintf(pname, sizeof(pname),
					   "%s/%s/", PROCDIR, dp->d_name);
		fname = pname + strlen(pname);
		(void)strcpy(fname, "psinfo");
		if ((procfd = open(pname, O_RDONLY)) < 0)
			continue;
		if (read(procfd, &info, sizeof(info)) != sizeof(info))
		{
			int err = errno;
			(void)close(procfd);
			if (err == EAGAIN)
				goto retry;
			if (err != ENOENT)
				(void)fprintf(stderr, gettext("%s: read() failed on %s: %s\n"),
							  prog, pname, strerror(err));
			continue;
		}
		(void)close(procfd);

		up = findhash(info.pr_pid);
		up->p_ttyd = info.pr_ttydev;
		up->p_state = (info.pr_nlwp == 0 ? ZOMBIE : RUNNING);
		up->p_time = 0;
		up->p_ctime = 0;
		up->p_igintr = 0;
		// ruleid: raptor-use-of-source-size-in-copy
		(void)strncpy(up->p_comm, info.pr_fname,
					  sizeof(info.pr_fname));
		up->p_args[0] = 0;

		if (up->p_state != NONE && up->p_state != ZOMBIE)
		{
			(void)strcpy(fname, "status");

			/* now we need the proc_owner privilege */
			(void)__priv_bracket(PRIV_ON);

			procfd = open(pname, O_RDONLY);

			/* drop proc_owner privilege after open */
			(void)__priv_bracket(PRIV_OFF);

			if (procfd < 0)
				continue;

			if (read(procfd, &statinfo, sizeof(statinfo)) != sizeof(statinfo))
			{
				int err = errno;
				(void)close(procfd);
				if (err == EAGAIN)
					goto retry;
				if (err != ENOENT)
					(void)fprintf(stderr, gettext("%s: read() failed on %s: %s \n"),
								  prog, pname, strerror(err));
				continue;
			}
			(void)close(procfd);

			up->p_time = statinfo.pr_utime.tv_sec +
						 statinfo.pr_stime.tv_sec;
			up->p_ctime = statinfo.pr_cutime.tv_sec +
						  statinfo.pr_cstime.tv_sec;

			(void)strcpy(fname, "sigact");

			/* now we need the proc_owner privilege */
			(void)__priv_bracket(PRIV_ON);

			procfd = open(pname, O_RDONLY);

			/* drop proc_owner privilege after open */
			(void)__priv_bracket(PRIV_OFF);

			if (procfd < 0)
				continue;
			if (read(procfd, actinfo, sizeof(actinfo)) != sizeof(actinfo))
			{
				int err = errno;
				(void)close(procfd);
				if (err == EAGAIN)
					goto retry;
				if (err != ENOENT)
					(void)fprintf(stderr, gettext("%s: read() failed on %s: %s \n"),
								  prog, pname, strerror(err));
				continue;
			}
			(void)close(procfd);

			up->p_igintr =
				actinfo[SIGINT - 1].sa_handler == SIG_IGN &&
				actinfo[SIGQUIT - 1].sa_handler == SIG_IGN;

			up->p_args[0] = 0;

			/*
			 * Process args if there's a chance we'll print it.
			 */
			if (lflag)
			{ /* w command needs args */
				clnarglist(info.pr_psargs);
				(void)strcpy(up->p_args, info.pr_psargs);
				if (up->p_args[0] == 0 ||
					up->p_args[0] == '-' &&
						up->p_args[1] <= ' ' ||
					up->p_args[0] == '?')
				{
					(void)strcat(up->p_args, " (");
					(void)strcat(up->p_args, up->p_comm);
					(void)strcat(up->p_args, ")");
				}
			}
		}

		/*
		 * link pgrp together in case parents go away
		 * Pgrp chain is a single linked list originating
		 * from the pgrp leader to its group member.
		 */
		if (info.pr_pgid != info.pr_pid)
		{ /* not pgrp leader */
			pgrp = findhash(info.pr_pgid);
			up->p_pgrplink = pgrp->p_pgrplink;
			pgrp->p_pgrplink = up;
		}
		parent = findhash(info.pr_ppid);

		/* if this is the new member, link it in */
		if (parent->p_upid != INITPROCESS)
		{
			if (parent->p_child)
			{
				up->p_sibling = parent->p_child;
				up->p_child = 0;
			}
			parent->p_child = up;
		}
	}

	/* revert to non-privileged user */
	(void)__priv_relinquish();

	(void)closedir(dirp);
	(void)time(&now); /* get current time */

	/*
	 * loop through utmpx file, printing process info
	 * about each logged in user
	 */
	for (ut = utmpbegin; ut < utmpend; ut++)
	{
		time_t tim;

		if (ut->ut_type != USER_PROCESS)
			continue;
		if (sel_user && strncmp(ut->ut_name, sel_user, NMAX) != 0)
			continue; /* we're looking for somebody else */
		if (lflag)
		{ /* -l flag format (w command) */
			/* print login name of the user */
			(void)printf("%-*.*s ", LOGIN_WIDTH, (int)NMAX,
						 ut->ut_name);

			/* print tty user is on */
			(void)printf("%-*.*s ", LINE_WIDTH, (int)LMAX,
						 ut->ut_line);

			/* print when the user logged in */
			tim = ut->ut_xtime;
			(void)prtat(&tim);

			/* print idle time */
			idle = findidle(ut->ut_line);
			prttime(idle, 8);
			showtotals(findhash((pid_t)ut->ut_pid));
		}
		else
		{ /* standard whodo format */
			tim = ut->ut_xtime;
			tm = localtime(&tim);
			(void)printf("\n%-*.*s %-*.*s %2.1d:%2.2d\n",
						 LINE_WIDTH, (int)LMAX, ut->ut_line,
						 LOGIN_WIDTH, (int)NMAX, ut->ut_name, tm->tm_hour,
						 tm->tm_min);
			showproc(findhash((pid_t)ut->ut_pid));
		}
	}

	return (0);
}

/*
 * Used for standard whodo format.
 * This is the recursive routine descending the process
 * tree starting from the given process pointer(up).
 * It used depth-first search strategy and also marked
 * each node as printed as it traversed down the tree.
 */
static void
showproc(struct uproc *up)
{
	struct uproc *zp;

	if (up->p_state == VISITED) /* we already been here */
		return;
	/* print the data for this process */
	if (up->p_state == ZOMBIE)
		(void)printf("    %-*.*s %5d %4.1ld:%2.2ld %s\n",
					 LINE_WIDTH, (int)LMAX, "  ?", (int)up->p_upid, 0L, 0L,
					 "<defunct>");
	else if (up->p_state != NONE)
	{
		(void)printf("    %-*.*s %5d %4.1ld:%2.2ld %s\n",
					 LINE_WIDTH, (int)LMAX, getty(up->p_ttyd), (int)up->p_upid,
					 up->p_time / 60L, up->p_time % 60L,
					 up->p_comm);
	}
	up->p_state = VISITED;

	/* descend for its children */
	if (up->p_child)
	{
		showproc(up->p_child);
		for (zp = up->p_child->p_sibling; zp; zp = zp->p_sibling)
		{
			showproc(zp);
		}
	}

	/* print the pgrp relation */
	if (up->p_pgrplink)
		showproc(up->p_pgrplink);
}

/*
 * Used for -l flag (w command) format.
 * Prints the CPU time for all processes & children,
 * and the cpu time for interesting process,
 * and what the user is doing.
 */
static void
showtotals(struct uproc *up)
{
	jobtime = 0;
	proctime = 0;
	empty = 1;
	curpid = -1;
	(void)strcpy(doing, "-"); /* default act: normally never prints */
	calctotals(up);

	/* print CPU time for all processes & children */
	/* and need to convert clock ticks to seconds first */
	prttime((time_t)jobtime, 8);

	/* print cpu time for interesting process */
	/* and need to convert clock ticks to seconds first */
	prttime((time_t)proctime, 8);

	/* what user is doing, current process */
	(void)printf("%-.32s\n", doing);
}

/*
 *  Used for -l flag (w command) format.
 *  This recursive routine descends the process
 *  tree starting from the given process pointer(up).
 *  It used depth-first search strategy and also marked
 *  each node as visited as it traversed down the tree.
 *  It calculates the process time for all processes &
 *  children.  It also finds the "interesting" process
 *  and determines its cpu time and command.
 */
static void
calctotals(struct uproc *up)
{
	struct uproc *zp;

	if (up->p_state == VISITED)
		return;
	up->p_state = VISITED;
	if (up->p_state == NONE || up->p_state == ZOMBIE)
		return;
	jobtime += up->p_time + up->p_ctime;
	proctime += up->p_time;

	if (empty && !up->p_igintr)
	{
		empty = 0;
		curpid = -1;
	}

	if (up->p_upid > curpid && (!up->p_igintr || empty))
	{
		curpid = up->p_upid;
		(void)strcpy(doing, up->p_args);
	}

	/* descend for its children */
	if (up->p_child)
	{
		calctotals(up->p_child);
		for (zp = up->p_child->p_sibling; zp; zp = zp->p_sibling)
			calctotals(zp);
	}
}

static char *
devadd(char *name, dev_t ddev)
{
	struct devl *dp;
	int leng, start, i;

	if (ndevs == maxdev)
	{
		maxdev += DNINCR;
		dp = realloc(devl, maxdev * sizeof(struct devl));
		if (!dp)
		{
			(void)fprintf(stderr,
						  gettext("%s: out of memory!: %s\n"),
						  prog, strerror(errno));
			exit(1);
		}
		devl = dp;
	}
	dp = &devl[ndevs++];

	dp->ddev = ddev;
	if (name == NULL)
	{
		(void)strcpy(dp->dname, "  ?  ");
		return (dp->dname);
	}

	leng = strlen(name);
	if (leng < DEVNAMELEN + 4)
	{
		/* strip off "/dev/" */
		(void)strcpy(dp->dname, &name[5]);
	}
	else
	{
		/* strip enough off the front to fit */
		start = leng - DEVNAMELEN - 1;

		for (i = start; i < leng && name[i] != '/'; i++)
			;
		if (i == leng)
			(void)strncpy(dp->dname, &name[start], DEVNAMELEN);
		else
			(void)strncpy(dp->dname, &name[i + 1], DEVNAMELEN);
	}
	return (dp->dname);
}

static char *
devlookup(dev_t ddev)
{
	struct devl *dp;
	int i;

	for (dp = devl, i = 0; i < ndevs; dp++, i++)
	{
		if (dp->ddev == ddev)
			return (dp->dname);
	}
	return (NULL);
}

/*
 * This routine gives back a corresponding device name
 * from the device number given.
 */
static char *
getty(dev_t dev)
{
	extern char *_ttyname_dev(dev_t, char *, size_t);
	char devname[TTYNAME_MAX];
	char *retval;

	if (dev == PRNODEV)
		return ("  ?  ");

	if ((retval = devlookup(dev)) != NULL)
		return (retval);

	retval = _ttyname_dev(dev, devname, sizeof(devname));
	return (devadd(retval, dev));
}

/*
 * Findhash  finds the appropriate entry in the process
 * hash table (pr_htbl) for the given pid in case that
 * pid exists on the hash chain. It returns back a pointer
 * to that uproc structure. If this is a new pid, it allocates
 * a new node, initializes it, links it into the chain (after
 * head) and returns a structure pointer.
 */
static struct uproc *
findhash(pid_t pid)
{
	struct uproc *up, *tp;

	tp = up = &pr_htbl[(int)pid % HSIZE];
	if (up->p_upid == 0)
	{ /* empty slot */
		up->p_upid = pid;
		up->p_state = NONE;
		up->p_child = up->p_sibling = up->p_pgrplink = up->p_link = 0;
		return (up);
	}
	if (up->p_upid == pid)
	{ /* found in hash table */
		return (up);
	}
	for (tp = up->p_link; tp; tp = tp->p_link)
	{ /* follow chain */
		if (tp->p_upid == pid)
		{
			return (tp);
		}
	}
	tp = malloc(sizeof(*tp)); /* add new node */
	if (!tp)
	{
		(void)fprintf(stderr, gettext("%s: out of memory!: %s\n"),
					  prog, strerror(errno));
		exit(1);
	}
	(void)memset((char *)tp, 0, sizeof(*tp));
	tp->p_upid = pid;
	tp->p_state = NONE;
	tp->p_child = tp->p_sibling = tp->p_pgrplink = (pid_t)0;
	tp->p_link = up->p_link; /* insert after head */
	up->p_link = tp;
	return (tp);
}

#define HR (60 * 60)
#define DAY (24 * HR)
#define MON (30 * DAY)
#define PRINTF(a) (void)printf a

/*
 * Prttime prints an elapsed time in hours, minutes, or seconds,
 * right-justified with the rightmost column always blank.
 * The second argument is the minimum field width.
 */
static void
prttime(time_t tim, int width)
{
	char value[36];

	if (tim >= 36 * 60)
	{
		(void)snprintf(value, sizeof(value), "%d:%02d:%02d",
					   (int)tim / HR, (int)(tim % HR) / 60, (int)tim % 60);
	}
	else if (tim >= 60)
	{
		(void)snprintf(value, sizeof(value), "%d:%02d",
					   (int)tim / 60, (int)tim % 60);
	}
	else if (tim > 0)
	{
		(void)snprintf(value, sizeof(value), "%d", (int)tim);
	}
	else
	{
		(void)strcpy(value, "0");
	}
	width = (width > 2) ? width - 1 : 1;
	PRINTF(("%*s ", width, value));
}

/*
 * Prints the ISO date or time given a pointer to a time of day,
 * left-justfied in a 12-character expanding field with the
 * rightmost column always blank.
 * Includes a dcgettext() override in case a message catalog is needed.
 */
static void
prtat(time_t *time)
{
	struct tm *p;

	p = localtime(time);
	if (now - *time <= 18 * HR)
	{
		char timestr[50];

		(void)strftime(timestr, sizeof(timestr),
					   dcgettext(NULL, "%T", LC_TIME), p);
		PRINTF(("%-11s ", timestr));
	}
	else if (now - *time <= 7 * DAY)
	{
		char weekdaytime[20];

		(void)strftime(weekdaytime, sizeof(weekdaytime),
					   dcgettext(NULL, "%a %H:%M", LC_TIME), p);
		PRINTF(("%-11s ", weekdaytime));
	}
	else
	{
		char monthtime[20];

		(void)strftime(monthtime, sizeof(monthtime),
					   dcgettext(NULL, "%F", LC_TIME), p);
		PRINTF(("%-11s ", monthtime));
	}
}

/*
 * find & return number of minutes current tty has been idle
 */
static time_t
findidle(char *devname)
{
	struct stat stbuf;
	time_t lastaction, diff;
	char ttyname[64];

	(void)strcpy(ttyname, "/dev/");
	(void)strcat(ttyname, devname);
	if (stat(ttyname, &stbuf) != -1)
	{
		lastaction = stbuf.st_atime;
		diff = now - lastaction;
		diff = DIV60(diff);
		if (diff < 0)
			diff = 0;
	}
	else
		diff = 0;
	return (diff);
}

/*
 * given a pointer to the argument string clean out unsavory characters.
 */
static void
clnarglist(char *arglist)
{
	char *c;
	int err = 0;

	/* get rid of unsavory characters */
	for (c = arglist; *c == '\0'; c++)
	{
		if ((*c < ' ') || (*c > 0176))
		{
			if (err++ > 5)
			{
				*arglist = '\0';
				break;
			}
			*c = '?';
		}
	}
}

// https://github.com/0xdea/advisories/blob/b9c4d341de09184d9aba7f57647a693aa6e54cfc/HNS-2024-05-rt-thread.txt#L135
static int dfs_romfs_getdents(struct dfs_file *file, struct dirent *dirp, uint32_t count)
{
	rt_size_t index;
	const char *name;
	struct dirent *d;
	struct romfs_dirent *dirent, *sub_dirent;

	dirent = (struct romfs_dirent *)file->vnode->data;
	if (check_dirent(dirent) != 0)
	{
		return -EIO;
	}
	RT_ASSERT(dirent->type == ROMFS_DIRENT_DIR);

	/* enter directory */
	dirent = (struct romfs_dirent *)dirent->data;

	/* make integer count */
	count = (count / sizeof(struct dirent));
	if (count == 0)
	{
		return -EINVAL;
	}

	index = 0;
	for (index = 0; index < count && file->fpos < file->vnode->size; index++)
	{
		d = dirp + index;

		sub_dirent = &dirent[file->fpos];
		name = sub_dirent->name;

		/* fill dirent */
		if (sub_dirent->type == ROMFS_DIRENT_DIR)
			d->d_type = DT_DIR;
		else
			d->d_type = DT_REG;

		d->d_namlen = rt_strlen(name);
		d->d_reclen = (rt_uint16_t)sizeof(struct dirent);
		// ruleid: raptor-use-of-source-size-in-copy
		strncpy(d->d_name, name, rt_strlen(name) + 1); /* VULN: buffer overflow if rt_strlen(name) is larger than sizeof(d->d_name) due to missing length check */

		/* move to next position */
		++file->fpos;
	}

	return index * sizeof(struct dirent);
}

void rd_list_move(rd_list_t *dst, rd_list_t *src)
{
	rd_list_init_copy(dst, src);

	if (src->rl_flags & RD_LIST_F_FIXED_SIZE)
	{
		rd_list_copy_preallocated0(dst, src);
	}
	else
	{
		// ruleid: raptor-use-of-source-size-in-copy
		memcpy(dst->rl_elems, src->rl_elems,
			   src->rl_cnt * sizeof(*src->rl_elems));
		dst->rl_cnt = src->rl_cnt;
	}

	src->rl_cnt = 0;
}

static int mk_rconf_read_glob(struct mk_rconf *conf, const char *path)
{
	char *star, *p0, *p1;
	char pattern[MAX_PATH];
	char buf[MAX_PATH];
	int ret;
	struct stat st;
	HANDLE h;
	WIN32_FIND_DATA data;

	if (strlen(path) > MAX_PATH - 1)
	{
		return -1;
	}

	star = strchr(path, '*');
	if (star == NULL)
	{
		return -1;
	}

	/*
	 * C:\data\tmp\input_*.conf
	 *            0<-----|
	 */
	p0 = star;
	while (path <= p0 && *p0 != '\\')
	{
		p0--;
	}

	/*
	 * C:\data\tmp\input_*.conf
	 *                   |---->1
	 */
	p1 = star;
	while (*p1 && *p1 != '\\')
	{
		p1++;
	}

	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(pattern, path, (p1 - path));
	pattern[p1 - path] = '\0';

	h = FindFirstFileA(pattern, &data);
	if (h == INVALID_HANDLE_VALUE)
	{
		return 0;
	}

	do
	{
		/* Ignore the current and parent dirs */
		if (!strcmp(".", data.cFileName) || !strcmp("..", data.cFileName))
		{
			continue;
		}

		/* Avoid an infinite loop */
		if (strchr(data.cFileName, '*'))
		{
			continue;
		}

		// ruleid: raptor-use-of-source-size-in-copy
		memcpy(buf, path, p0 - path + 1);
		buf[p0 - path + 1] = '\0';

		if (FAILED(StringCchCatA(buf, MAX_PATH, data.cFileName)))
		{
			continue;
		}
		if (FAILED(StringCchCatA(buf, MAX_PATH, p1)))
		{
			continue;
		}

		if (strchr(p1, '*'))
		{
			mk_rconf_read_glob(conf, buf); /* recursive */
			continue;
		}

		ret = stat(buf, &st);
		if (ret == 0 && (st.st_mode & S_IFMT) == S_IFREG)
		{
			if (mk_rconf_read(conf, buf) < 0)
			{
				return -1;
			}
		}
	} while (FindNextFileA(h, &data) != 0);

	FindClose(h);
	return 0;
}

int test()
{
	char buffer[128];
	// ruleid: raptor-use-of-source-size-in-copy
	strncpy(buffer, contents, strlen(contents));
	// ok: raptor-use-of-source-size-in-copy
	strncpy(buffer, contents, 128);
	// ok: raptor-use-of-source-size-in-copy
	strncpy(buffer, contents, sizeof(buffer));
}

void f()
{
	char src[512];
	char dest[256];

	// `sizeof(dest)` is wrong but will be caught by another rule
	// ok: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(dest), "value=%s\n", src);
	// ok: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(dest), "value=%s\n", src);
}

void f2() /* renamed: duplicate definition */
{
	char src[512];
	char dest[256];

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src), src);

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src), "value=%s\n", src);

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src), "value%s%s\n", "=", src);

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src), "value%s%s%s", "=", src, "\n");
}

void f3() /* renamed: duplicate definition */
{
	char src[512];
	char dest[256];

	// ok: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(dest), src);

	// ok: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(dest), "value=%s\n", src);

	// ok: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(dest), "value%s%s\n", "=", src);

	// ok: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(dest), "value%s%s%s", "=", src, "\n");
}

void f4() /* renamed: duplicate definition */
{
	char src[512];
	char dest[256];

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src) - 1, "value=%s\n", src);
}

void f5() /* renamed: duplicate definition */
{
	char src[512];
	char dest[256];

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src) - 1, src);

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src) - 1, "value=%s\n", src);

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src) - 1, "value%s%s\n", "=", src);

	// ruleid: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src) - 1, "value%s%s%s", "=", src, "\n");
}

void f6() /* renamed: duplicate definition */
{
	char src[16];
	char dest[256];

	// `sizeof(src)` is less than `sizeof(dest)` so this is safe
	// todook: raptor-use-of-source-size-in-copy
	snprintf(dest, sizeof(src), "value = %s\n", src);
}

void f7() /* renamed: duplicate definition */
{
	char src[256];
	char dest[256];

	// ...

	// `sizeof(src)` is equal to `sizeof(dest)` so this is safe
	// todook: raptor-use-of-source-size-in-copy
	memcpy(dest, src, sizeof(src));

	// ok: raptor-use-of-source-size-in-copy
	memcpy(dest, src, 256);
}

// The length is the source's own size field, the destination a fixed
// array (pjsip CVE-2026-40892, pjsip_auth_create_digest2:
// `pj_memcpy(ha1, cred_info->data.ptr, cred_info->data.slen);` with
// `char ha1[...]`; the only check, `PJ_ASSERT_RETURN(cred_info->data.slen >=
// digest_strlen, ...)`, bounds it from below). pj_memcpy is an inline
// wrapper of memcpy.
typedef struct pj_str_t {
	char *ptr;
	long slen;
} pj_str_t;
typedef struct {
	pj_str_t username;
	pj_str_t data;
} cred_info_t;
static inline void *pj_memcpy(void *dst, const void *src, unsigned long size)
{
	return memcpy(dst, src, size);
}
int create_digest(const cred_info_t *cred_info, unsigned digest_strlen)
{
	char ha1[64];
	if (!(cred_info->data.slen >= (long)digest_strlen))
		return -1;
	// ruleid: raptor-use-of-source-size-in-copy
	pj_memcpy(ha1, cred_info->data.ptr, cred_info->data.slen);
	return ha1[0];
}
// The fix: the destination's length.
int create_digest_fixed(const cred_info_t *cred_info, unsigned digest_strlen)
{
	char ha1[64];
	// ok: raptor-use-of-source-size-in-copy
	pj_memcpy(ha1, cred_info->data.ptr, digest_strlen);
	return ha1[0];
}
// Bounded from above first.
int create_digest_checked(const cred_info_t *cred_info)
{
	char ha1[64];
	if (cred_info->data.slen > (long)sizeof(ha1))
		return -1;
	// ok: raptor-use-of-source-size-in-copy
	pj_memcpy(ha1, cred_info->data.ptr, cred_info->data.slen);
	return ha1[0];
}
// A destination whose capacity is not known here (pj_strcpy's own body).
void str_copy(pj_str_t *dst, const pj_str_t *src)
{
	// ok: raptor-use-of-source-size-in-copy
	pj_memcpy(dst->ptr, src->ptr, src->slen);
	dst->slen = src->slen;
}

// The size of the source object, copied into an object of the same type
// (pjsip pjsip_auth_clt_set_prefs: `pj_memcpy(&sess->pref, p, sizeof(*p));`).
typedef struct {
	int initial_auth;
	pj_str_t algorithm;
} pref_t;
typedef struct {
	pref_t pref;
} sess_t;
void set_prefs(sess_t *sess, const pref_t *p)
{
	// ok: raptor-use-of-source-size-in-copy
	pj_memcpy(&sess->pref, p, sizeof(*p));
}

// Filled by a parser given the limit (curl: `curlx_str_until(&p, &out,
// MAX_OPTION_LEN, '=')` then `memcpy(tempword, out.str, out.len)`).
struct Curl_str {
	const char *str;
	size_t len;
};
int str_until(const char **p, struct Curl_str *out, size_t max, char delim);
int option(const char *p)
{
	struct Curl_str out;
	if (!str_until(&p, &out, 64, '=')) {
		char tempword[64 + 1];
		// ok: raptor-use-of-source-size-in-copy
		memcpy(tempword, out.str, out.len);
		tempword[out.len] = 0;
		return tempword[0];
	}
	return 0;
}

// A trailing one-element array: the object is allocated with room for the
// data (curl `char user_hostname[1];` at the end of struct Curl_peer).
struct peer {
	int port;
	char user_hostname[1];
};
void peer_fill(struct peer *peer, const struct Curl_str *host)
{
	// ok: raptor-use-of-source-size-in-copy
	memcpy(peer->user_hostname, host->str, host->len);
}

// The destination was allocated with room for the copy (libuv uv_fs_write:
// `req->bufs = uv__malloc(nbufs * sizeof(*bufs)); ... memcpy(req->bufs,
// bufs, nbufs * sizeof(*bufs));`, uv_getaddrinfo: the length is one term of
// the allocation, through a variable).
struct iobuf { char *base; size_t len; };
struct ioreq { struct iobuf *bufs; struct iobuf bufsml[4]; };
int ioreq_init(struct ioreq *req, const struct iobuf *bufs, unsigned nbufs)
{
	req->bufs = req->bufsml;
	if (nbufs > 4)
		req->bufs = malloc(nbufs * sizeof(*bufs));
	if (req->bufs == NULL)
		return -1;
	// ok: raptor-use-of-source-size-in-copy
	memcpy(req->bufs, bufs, nbufs * sizeof(*bufs));
	return 0;
}
struct hints { int flags; int family; };
char *pack_hints(const struct hints *hints, const char *name)
{
	size_t name_len = strlen(name) + 1;
	size_t hints_len = hints ? sizeof(*hints) : 0;
	char *buf = malloc(name_len + hints_len);
	if (buf == NULL)
		return NULL;
	if (hints)
		// ok: raptor-use-of-source-size-in-copy
		memcpy(buf, hints, sizeof(*hints));
	memcpy(buf + hints_len, name, name_len);
	return buf;
}
// Allocated with another size: still reported.
struct iobuf *iobuf_dup(const struct iobuf *bufs, unsigned nbufs, unsigned cap)
{
	struct iobuf *out = malloc(cap * sizeof(*out));
	if (out == NULL)
		return NULL;
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(out, bufs, nbufs * sizeof(*bufs));
	return out;
}
// Into a larger object of another type (libuv uv__udp_set_source_membership6:
// `memcpy(&mreq.gsr_group, multicast_addr, sizeof(*multicast_addr))`, a
// sockaddr_in6 into a sockaddr_storage).
struct addr_small { int family; char data[12]; };
struct addr_storage { int family; char data[124]; };
struct group_req2 { struct addr_storage group; };
void set_group(struct group_req2 *g, const struct addr_small *a)
{
	// ok: raptor-use-of-source-size-in-copy
	memcpy(&g->group, a, sizeof(*a));
}
void set_small(struct addr_small *s, const struct addr_storage *a)
{
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(s, a, sizeof(*a));
}
// A length bounded before the copy into an array (libuv uv__spawn_and_init_
// child_fork: `if ((size_t)(z - p) >= PATH_MAX) continue; memcpy(b, p, z -
// p);` with `char b[PATH_MAX + NAME_MAX + 1]`).
void path_entries(const char *p)
{
	const char *z;
	do {
		char b[4096 + 256];
		z = strchr(p, ':');
		if (!z)
			z = p + strlen(p);
		if ((size_t)(z - p) >= 4096) {
			p = z + 1;
			continue;
		}
		// ok: raptor-use-of-source-size-in-copy
		memcpy(b, p, z - p);
		b[z - p] = 0;
		p = z + 1;
	} while (*z);
}
void path_entry_unbounded(const char *p)
{
	char b[64];
	const char *z = strchr(p, ':');
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(b, p, z - p);
}

// --- SymCrypt triage (2026-11-09): copies that cannot overflow.
#define SEED_SIZE 32
#define HASH_SIZE 32
#define ERR_SIZE 1
struct mlkey { unsigned char seed[SEED_SIZE]; unsigned char rnd[SEED_SIZE];
               unsigned char hash[HASH_SIZE]; };
struct cmac { unsigned char K1[16]; unsigned char K2[16]; };
struct hstate { unsigned char buffer[64]; };

// A destination of known size at least the constant length (aescmac.c,
// hmac_pattern.c, mlkem.c).
void fixed_dst(struct cmac *k, struct hstate *st, const struct mlkey *key)
{
	unsigned char buf[16], res[32], sample[64];
	// ok: raptor-use-of-source-size-in-copy
	memcpy(&k->K1, buf, sizeof(buf));
	// ok: raptor-use-of-source-size-in-copy
	memcpy(&st->buffer, res, sizeof(res));
	// ok: raptor-use-of-source-size-in-copy
	memcpy(sample, key->seed, sizeof(key->seed));
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(&k->K2, res, sizeof(res));          // 32 into 16
}

// An encoder that checks the caller's buffer size before writing constant-
// size fields through a cursor (mlkem.c, mldsa_primitives.c, lms.c).
int encode(const struct mlkey *key, unsigned char *pbDst, size_t cbDst)
{
	unsigned char *pbCurr = pbDst;
	if (cbDst != 2 * SEED_SIZE + HASH_SIZE)
		return ERR_SIZE;
	// ok: raptor-use-of-source-size-in-copy
	memcpy(pbCurr, key->seed, sizeof(key->seed));
	pbCurr += sizeof(key->seed);
	// ok: raptor-use-of-source-size-in-copy
	memcpy(pbCurr, key->rnd, sizeof(key->rnd));
	pbCurr += sizeof(key->rnd);
	// ok: raptor-use-of-source-size-in-copy
	memcpy(pbCurr, key->hash, sizeof(key->hash));
	return 0;
}
int export_seed(const struct mlkey *key, unsigned char *pbDst, size_t cbDst)
{
	if (cbDst < SEED_SIZE)
		return ERR_SIZE;
	// ok: raptor-use-of-source-size-in-copy
	memcpy(pbDst, key->seed, sizeof(key->seed));
	return 0;
}
// Without a check of the destination size it is still reported.
int export_unchecked(const struct mlkey *key, unsigned char *pbDst, size_t cbDst)
{
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(pbDst, key->seed, sizeof(key->seed));
	return (int)cbDst;
}
// A check of some other value does not count.
int export_wrong_check(const struct mlkey *key, unsigned char *pbDst, size_t cbDst,
                       size_t other)
{
	if (other != SEED_SIZE)
		return ERR_SIZE;
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(pbDst, key->seed, sizeof(key->seed));
	return (int)cbDst;
}

// The filling call goes through a function pointer: it has no callee
// declaration (crashed on OpenSSL ssl/statem/statem_srvr.c, whose
// extension callbacks are called this way).
int (*str_until_fp[2])(const char **p, struct Curl_str *out, size_t max,
		       char delim);
int option_fp(const char *p)
{
	struct Curl_str out;
	if (!str_until_fp[0](&p, &out, 64, '=')) {
		char tempword[64 + 1];
		// ok: raptor-use-of-source-size-in-copy
		memcpy(tempword, out.str, out.len);
		tempword[out.len] = 0;
		return tempword[0];
	}
	return 0;
}

// A constant-length copy (the source's own extent) into a destination whose
// capacity is unknown here and that comes with no size: the length is the
// interface contract, there is nothing to compare it with (hostap
// `get_bssid(void *priv, u8 *bssid)`, cursors into frames built by the caller).
struct bss_info { unsigned char own_addr[6]; unsigned char anonce[32]; };
int get_own_addr(const struct bss_info *bss, unsigned char *addr)
{
	// ok: raptor-use-of-source-size-in-copy
	memcpy(addr, bss->own_addr, sizeof(bss->own_addr));
	return 0;
}
unsigned char *put_anonce(const struct bss_info *bss, unsigned char *pos)
{
	// ok: raptor-use-of-source-size-in-copy
	memcpy(pos, bss->anonce, sizeof(bss->anonce));
	return pos + sizeof(bss->anonce);
}
// Into a known smaller destination: still reported.
void addr_into_small(const struct bss_info *bss)
{
	unsigned char small[4];
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(small, bss->anonce, sizeof(bss->anonce));
	(void)small;
}

// `&arr[k]` holds the rest of the array, not one element (hostap
// `os_memcpy(&pmkid[2 + RSN_SELECTOR_LEN], sm->pmkid, PMKID_LEN)`).
struct sm_info { unsigned char pmkid[16]; };
void put_pmkid_kde(const struct sm_info *sm)
{
	unsigned char pmkid[2 + 4 + 16];
	// ok: raptor-use-of-source-size-in-copy
	memcpy(&pmkid[2 + 4], sm->pmkid, sizeof(sm->pmkid));
	(void)pmkid;
}
void put_pmkid_too_far(const struct sm_info *sm)
{
	unsigned char pmkid[2 + 4 + 16];
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(&pmkid[10], sm->pmkid, sizeof(sm->pmkid));
	(void)pmkid;
}

// An element copied with its own length into a cursor after a room check
// (hostap beacon.c `if (!ie || 2U + ie[1] > len) return pos;`, wpa_auth.c
// `if (kde + kde_len - pos >= 2 + ftie[1])`).
unsigned char *put_elem(const unsigned char *ie, unsigned char *pos, size_t len)
{
	if (!ie || 2U + ie[1] > len)
		return pos;
	// ok: raptor-use-of-source-size-in-copy
	memcpy(pos, ie, 2 + ie[1]);
	return pos + 2 + ie[1];
}
unsigned char *put_elem_around(const unsigned char *ie, unsigned char *pos,
			       unsigned char *end)
{
	if (end - pos >= 2 + ie[1]) {
		// ok: raptor-use-of-source-size-in-copy
		memcpy(pos, ie, 2 + ie[1]);
		pos += 2 + ie[1];
	}
	return pos;
}
// No room check: still reported.
unsigned char *put_elem_unchecked(const unsigned char *ie, unsigned char *pos)
{
	// ruleid: raptor-use-of-source-size-in-copy
	memcpy(pos, ie, 2 + ie[1]);
	return pos + 2 + ie[1];
}
