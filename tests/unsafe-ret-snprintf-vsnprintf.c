#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>

// stubs so that the test compiles
#pragma clang diagnostic ignored "-Wint-conversion"
#pragma clang diagnostic ignored "-Wreturn-type"
char *username, *password;
int len, days, hours, minutes, seconds, i;
char buf[1024], numstr[64], *out, *result;
void write_log(int, char *, size_t);
void foo(void);

#define BUFSIZE 256
#define SIZE(x, y) (sizeof(x) - ((y) - (x)))

void copy_string(char *string)
{
	char buf[BUFSIZE];
	size_t length;

	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	length = snprintf(buf, BUFSIZE, "%s", string);

	// use length to access buf
}

void bad()
{
	char buf[1024], *ptr;
	ptr = buf;
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	ptr += snprintf(ptr, SIZE(buf, ptr), "user: %s\n", username);
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	ptr += snprintf(ptr, SIZE(buf, ptr), "pass: %s\n", password);
}

#define PRIx64 "llx"

void bad2()
{
	// ...

	// excluded due to the format string regex used to reduce false positives
	// todoruleid: raptor-unsafe-ret-snprintf-vsnprintf
	len = snprintf(buf, sizeof(buf) - 1,
				   "Fluent Bit has been running: "
				   " %i day%s, %i hour%s, %i minute%s and %i second%s",
				   days, (days > 1) ? "s" : "", hours,
				   (hours > 1) ? "s" : "", minutes,
				   (minutes > 1) ? "s" : "", seconds,
				   (seconds > 1) ? "s" : "");

	// ...
}

int log_msg(int fd, char *fmt, ...)
{
	char buffer[BUFSIZE];
	int n;
	va_list ap;

	va_start(ap, fmt);

	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	n = vsnprintf(buffer, sizeof(buffer), fmt, ap);

	if (n >= BUFSIZE - 2)
		buffer[sizeof(buffer) - 2] = '\0';

	strcat(buffer, "\n");

	va_end(ap);

	write_log(fd, buffer, strlen(buffer));

	return 0;
}


int test()
{
	char myname[5];
	// there is an overflow, but the source buffer is constant, so we're not really interested in this case
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	int ret = snprintf(myname, 10, "0123456789");

	char name2[5] = "1234";
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(0, 0, "My name is: %s", name2);
	char *p = (char *)malloc(len);
	snprintf(p, len, "My name is: %s", name2);

	// prints 123
	printf("%s", p);

	return 0;
}

char *f(const char *input)
{
	char buf[128];
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "%s", input);

	char *out = malloc(len + 1);
	// This isn't technically a vulnerability but it is suspicious:
	// * `snprintf(...)` will not return `-1` because the format string is valid
	// * `buf` will be NUL-terminated, because `128 > 0`
	// * `strncpy(...)` will only copy `max(strlen(buf), len + 1)` characters
	// * `strlen(buf)` is less than `len + 1`, so `out` will be NUL-terminated
	strncpy(out, buf, len + 1);

	// OOB read
	memcpy(out, buf, len + 1);

	return out;
}

char *non_string(const char *input, size_t n)
{
	char buf[128];
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "%u", n);

	memcpy(out, buf, len + 1);

	return out;
}

char *f2(const char *input)
{
	char buf[128];
	// there is a length check below
	// todook: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "any_cmd '%s'", input);
	if (len < 0 || len > 128 - 1)
	{
		return NULL;
	}

	char *out = malloc(len);
	strncpy(out, buf, len);
	return out;
}

char *f3(const char *input)
{
	char buf[128];
	// there is a length check below
	// todook: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "any_cmd '%s'", input);
	if (len >= sizeof(buf))
	{
		return NULL;
	}

	char *out = malloc(len);
	strncpy(out, buf, len);
	return out;
}

char *f4(const char *input)
{
	char buf[128];
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "any_cmd '%s'", input);
	snprintf(buf, 128 - len, "foo");
}

char *f5(const char *input)
{
	char buf[128];
	// there is a length check below
	// todook: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "any_cmd '%s'", input);
	if (sizeof(buf) <= len)
	{
		return NULL;
	}

	char *out = malloc(len);
	strncpy(out, buf, len);
	return out;
}

size_t f6(const char *input)
{
	char buf[128];
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "input=%s", input);
	return strnlen(buf, len);
}

size_t f7()
{
	char buf[128];
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "foo");
	return strnlen(buf, len);
}

size_t f8(const char *input)
{
	char buf[128];
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int len = snprintf(buf, 128, "input=%s", input);
	return strncasecmp(buf, "input=foo", len);
}

void f9(const char *input)
{
	char buf[128];
	int len = 0;
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	len += snprintf(&buf[len], 128, "input=%s, input");
	return &buf[len] - buf;
}

void wide_strings(const wchar_t *input)
{
	wchar_t buf[128];
	int len = 0;
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	len += snprintf(&buf[len], 128, "input=%ls, input");
	return &buf[len] - buf;
}

static char *gen_text(const char *prefix, const char *sub_prefix, char *buf, size_t sz)
{
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int x = snprintf(buf, sz, "%s-%s-", prefix, sub_prefix);

	// This isn't sanitized because of the `sz - 1` on the RHS
	for (; (size_t)x < sz - 1; x++)
		buf[x] = *prefix;

	buf[x++] = 'x';
	buf[x] = '\0';
	return buf;
}

static char *
int_to_roman(int number, const char *p)
{
	int len;
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	len = snprintf(numstr, sizeof(numstr), "%s", p);

	for (p = numstr; *p != '\0'; p++, --len)
	{
		foo();
	}

	for (p = numstr; *p != '\0'; p++, len--)
	{
		foo();
	}

	// TODO: `i < len` is a sanitizer so we can't match on it being used as a
	// loop condition

	for (; i < len;)
	{
		foo();
	}

	for (i = 0; i < len;)
	{
		foo();
	}

	for (; i < len; i++)
	{
		foo();
	}

	for (i = 0; i < len; i++)
	{
		foo();
	}

	for (int i = 0; i < len;)
	{
		foo();
	}

	for (int i = 0; i < len; i++)
	{
		foo();
	}

	for (int i = 0, j = 0; i < len; i++)
	{
		foo();
	}

	return result;
}

// Measure, allocate, then print (nghttp2 session_call_error_callback,
// nghttp3_unreachable_fail): the first call is given no buffer and returns
// the size needed; the second prints the same format into a buffer of that
// size plus one, so its result fits.
#include <stdarg.h>
char *measured(const char *fmt, ...)
{
	va_list ap;
	char *buf;
	size_t bufsize;
	int rv;
	va_start(ap, fmt);
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	rv = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (rv < 0)
		return NULL;
	bufsize = (size_t)(rv + 1);
	buf = malloc(bufsize);
	if (buf == NULL)
		return NULL;
	va_start(ap, fmt);
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	rv = vsnprintf(buf, bufsize, fmt, ap);
	va_end(ap);
	if (rv < 0) {
		free(buf);
		return NULL;
	}
	buf[rv] = 0;
	return buf;
}
char *measured_snprintf(const char *file, const char *func)
{
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	int rv = snprintf(NULL, 0, "%s: %s\n", file, func);
	size_t buflen = (size_t)rv + 1;
	char *buf = malloc(buflen);
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	rv = snprintf(buf, buflen, "%s: %s\n", file, func);
	return buf + rv;
}
// Sized from another format: still reported.
char *measured_other(const char *file, const char *func)
{
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	int rv = snprintf(NULL, 0, "%s", file);
	size_t buflen = (size_t)rv + 1;
	char *buf = malloc(buflen);
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	rv = snprintf(buf, buflen, "%s: %s\n", file, func);
	return buf + rv;
}

int main()
{
	printf("Hello, World!");
	return 0;
}

// The result compared with the size given to the call: truncation is
// detected before the length is used (OpenVPN
// `len = vsnprintf(tmp, sizeof(tmp), format, ap); if (len < 0 || len >= (int)sizeof(tmp)) return false;`).
#define MAXLEN 256
int format_checked(const char *fmt, va_list ap)
{
	char tmp[MAXLEN];
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	int len = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	if (len < 0 || len >= (int)sizeof(tmp))
		return -1;
	return len;
}

int format_macro_size(char *out, const char *s)
{
	int stat;
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	stat = snprintf(out, MAXLEN, "%s", s);
	if (stat >= MAXLEN)
		return -1;
	return stat;
}

int format_unchecked(char *out, size_t size, const char *s)
{
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	int n = snprintf(out, size, "%s", s);
	return n;
}

// Truncation checked through a helper that compares its two parameters
// (hostap `static inline int os_snprintf_error(size_t size, int res)
// { return res < 0 || (unsigned int) res >= size; }`).
static inline int snprintf_error(size_t size, int res)
{
	return res < 0 || (unsigned int)res >= size;
}
int helper_checked(char *pos, char *end, const char *s)
{
	int ret;
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	ret = snprintf(pos, end - pos, "name=%s\n", s);
	if (snprintf_error(end - pos, ret))
		return -1;
	return ret;
}
int helper_checked_branches(char *pos, char *end, const char *s, int full)
{
	int res;
	if (full)
		// ok: raptor-unsafe-ret-snprintf-vsnprintf
		res = snprintf(pos, end - pos, "%s full\n", s);
	else
		// ok: raptor-unsafe-ret-snprintf-vsnprintf
		res = snprintf(pos, end - pos, "%s\n", s);
	if (snprintf_error(end - pos, res))
		return -1;
	return res;
}
// A helper that only tests the sign does not detect truncation.
static inline int snprintf_negative(size_t size, int res)
{
	(void)size;
	return res < 0;
}
int helper_sign_only(char *pos, char *end, const char *s)
{
	int ret;
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	ret = snprintf(pos, end - pos, "name=%s\n", s);
	if (snprintf_negative(end - pos, ret))
		return -1;
	return ret;
}
// Helper given another size than the call's: still reported.
int helper_other_size(char *pos, char *end, size_t cap, const char *s)
{
	int ret;
	// ruleid: raptor-unsafe-ret-snprintf-vsnprintf
	ret = snprintf(pos, end - pos, "name=%s\n", s);
	if (snprintf_error(cap, ret))
		return -1;
	return ret;
}

// Buffer sized directly by a measure of the same format plus one
// (hostap wpa_msg: `buflen = vsnprintf(NULL, 0, fmt, ap) + 1;`).
void msg_measured(const char *fmt, ...)
{
	va_list ap;
	char *buf;
	int buflen, len;
	va_start(ap, fmt);
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	buflen = vsnprintf(NULL, 0, fmt, ap) + 1;
	va_end(ap);
	buf = malloc(buflen);
	va_start(ap, fmt);
	// ok: raptor-unsafe-ret-snprintf-vsnprintf
	len = vsnprintf(buf, buflen, fmt, ap);
	va_end(ap);
	write_log(1, buf, len);
}
