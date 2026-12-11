#                                               -*- Autoconf -*-
# Process this file with autoconf to produce a configure script.

AC_PREREQ([2.68])
AC_INIT([CaumeDSE], [2.83.11], [0h3rr3r4@gmail.com])
AM_INIT_AUTOMAKE([dist-bzip2 color-tests readme-alpha])
AC_CONFIG_SRCDIR([function_tests.c])
AC_CONFIG_HEADERS([config.h])
AC_CONFIG_MACRO_DIRS([m4 m4.local])

# Checks for programs.
AC_PROG_CXX
AC_PROG_AWK
AC_PROG_CC
AC_PROG_CPP
AC_PROG_INSTALL
AC_PROG_LN_S
AC_PROG_MAKE_SET
AC_PROG_RANLIB
AC_CANONICAL_BUILD
AC_CANONICAL_HOST
AM_PROG_CC_C_O

AC_PATH_PROGS([PERL], [perl5 perl])
perl_version="5.10.0"
AS_IF([test -n "$PERL"], [
        AC_MSG_CHECKING([for perl version >= $perl_version])
        $PERL -e "use $perl_version;" > /dev/null 2>&1
        AS_IF([test $? -ne 0],
                [AC_MSG_ERROR([perl version $perl_version or newer is required])],
                [AC_MSG_RESULT([yes])])
        PERL_CCOPTS=`$PERL -MExtUtils::Embed -e ccopts --`
        PERL_LDOPTS=`$PERL -MExtUtils::Embed -e ldopts --`
        PERL_INCLUDES=`$PERL -MExtUtils::Embed -e perl_inc`
    ],
    [AC_MSG_ERROR([could not find a suitable perl interpreter])])
AC_SUBST([PERL_CCOPTS])
AC_SUBST([PERL_LDOPTS])

# Checks for libraries.
AC_MSG_NOTICE([ ----- Looking for required libraries -----])
AC_CHECK_LIB([c], [printf], [], AC_MSG_ERROR([Library libc not found!]))
AC_CHECK_LIB([crypt], [crypt], [], AC_MSG_ERROR([Library libcrypt not found!]))
AC_CHECK_LIB([crypto], [EVP_EncryptInit_ex], [], AC_MSG_ERROR([Library libcrypto not found!]))
AC_CHECK_LIB([dl], [dlopen], [], AC_MSG_ERROR([Library libdl not found!]))
AC_CHECK_LIB([m], [cos], [], AC_MSG_ERROR([Library libm not found!]))
AC_CHECK_LIB([microhttpd], [MHD_start_daemon], [], AC_MSG_ERROR([Library libmicrohttpd not found!]))
AC_CHECK_LIB([nsl], [gethostbyname], [], AC_MSG_ERROR([Library libnsl not found!]))
AC_CHECK_LIB([perl], [perl_parse], [], AC_MSG_ERROR([Library libperl not found!]), [$PERL_LDOPTS])
AC_CHECK_LIB([pthread], [pthread_create], [], AC_MSG_ERROR([Library libpthread not found!]))
AC_CHECK_LIB([util], [openpty], [], AC_MSG_ERROR([Library libutil not found!]))
AC_CHECK_LIB([gnutls], [gnutls_global_init], [], AC_MSG_ERROR([Library gnutls not found!]))
AC_CHECK_LIB([sqlite3], [sqlite3_open], [], AC_MSG_ERROR([Library sqlite3 not found!]))
AC_CHECK_FUNCS([sqlite3_serialize sqlite3_deserialize])

AC_ARG_ENABLE([HTTPS-STORAGE],
    [AS_HELP_STRING([--enable-HTTPS-STORAGE], [enable the HTTPS archive provider (libcurl 7.85+)])],
    [], [enable_HTTPS_STORAGE=no])
AS_CASE([$enable_HTTPS_STORAGE], [yes], [
    LIBS="-lcurl $LIBS"
    AC_MSG_CHECKING([for libcurl 7.85 or newer])
    AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include <curl/curl.h>
        #if LIBCURL_VERSION_NUM < 0x075500
        #error libcurl 7.85 required
        #endif]], [[curl_easy_cleanup(curl_easy_init());]])],
        [AC_MSG_RESULT([yes])], [AC_MSG_FAILURE([HTTPS storage requires libcurl 7.85 or newer development files])])
    AC_DEFINE([CDSE_ENABLE_HTTPS_STORAGE], [1], [Enable the HTTPS archive provider])
], [no], [], [AC_MSG_ERROR([unsupported --enable-HTTPS-STORAGE value: $enable_HTTPS_STORAGE])])


# Checks for header files.
AC_MSG_NOTICE([ ----- Looking for required C include files -----])
AC_CHECK_HEADERS([fcntl.h], [], AC_MSG_ERROR([Include file <fcntl.h> not found!]))
AC_CHECK_HEADERS([locale.h], [], AC_MSG_ERROR([Include file <locale.h> not found!])) 
AC_CHECK_HEADERS([stdint.h], [], AC_MSG_ERROR([Include file <stdint.h> not found!]))
AC_CHECK_HEADERS([stdlib.h], [], AC_MSG_ERROR([Include file <stdlib.h> not found!]))
AC_CHECK_HEADERS([string.h], [], AC_MSG_ERROR([Include file <string.h> not found!]))
AC_CHECK_HEADERS([sys/socket.h], [], AC_MSG_ERROR([Include file <sys/socket.h> not found!]))
AC_CHECK_HEADERS([sys/time.h], [], AC_MSG_ERROR([Include file <time.h> not found!]))
AC_CHECK_HEADERS([unistd.h], [], AC_MSG_ERROR([Include file <unistd.h> not found!]))
AC_CHECK_HEADERS([ctype.h], [], AC_MSG_ERROR([Include file <ctype.h> not found!]))
AC_CHECK_HEADERS([stdarg.h], [], AC_MSG_ERROR([Include file <stdarg.h> not found!]))
AC_CHECK_HEADERS([stdio.h], [], AC_MSG_ERROR([Include file <stdio.h> not found!]))
AC_CHECK_HEADERS([sys/types.h], [], AC_MSG_ERROR([Include file <sys/types.h> not found!]))
AC_CHECK_HEADERS([sys/stat.h], [], AC_MSG_ERROR([Include file <sys/stat.h> not found!]))
AC_CHECK_HEADERS([sys/select.h], [], AC_MSG_ERROR([Include file <sys/select.h> not found!]))

# Check for sqlite3 required headers
AC_MSG_NOTICE([ ----- Looking for required sqlite3 include files -----])
AC_CHECK_HEADERS([sqlite3.h], [], AC_MSG_ERROR([Include file <sqlite3.h> not found!]))
AC_CHECK_HEADERS([sqlite3ext.h], [], AC_MSG_ERROR([Include file <sqlite3ext.h> not found!]))

# Check for libmicrohttpd required headers
AC_MSG_NOTICE([ ----- Looking for required Libmicrohttpd include files -----])
AC_CHECK_HEADERS([microhttpd.h], [], AC_MSG_ERROR([Include file <microhttpd.h> not found!]))

# Check for OpenSSL required headers
AC_MSG_NOTICE([ ----- Looking for required OpenSSL include files -----])
AC_CHECK_HEADERS([openssl/bio.h], [], AC_MSG_ERROR([Include file <openssl/bio.h> not found!]))
AC_CHECK_HEADERS([openssl/err.h], [], AC_MSG_ERROR([Include file <openssl/err.h> not found!]))
AC_CHECK_HEADERS([openssl/rand.h], [], AC_MSG_ERROR([Include file <openssl/rand.h> not found!]))
AC_CHECK_HEADERS([openssl/bn.h], [], AC_MSG_ERROR([Include file <openssl/bn.h> not found!]))
AC_CHECK_HEADERS([openssl/hmac.h], [], AC_MSG_ERROR([Include file <openssl/hmac.h> not found!]))
AC_CHECK_HEADERS([openssl/evp.h], [], AC_MSG_ERROR([Include file <openssl/evp.h> not found!]))
AC_CHECK_HEADERS([openssl/buffer.h], [], AC_MSG_ERROR([Include file <openssl/buffer.h> not found!]))

# Check for GnuTLS system headers     
AC_MSG_NOTICE([ ----- Looking for required GnuTLS include files -----])
AC_CHECK_HEADERS([gnutls/gnutls.h], [], AC_MSG_ERROR([Include file <gnutls/gnutls.h> not found!]))
AC_CHECK_HEADERS([gnutls/x509.h], [], AC_MSG_ERROR([Include file <gnutls/x509.h> not found!]))

# Check for Perl embedded interpreter required headers
AC_MSG_NOTICE([ ----- Looking for required PERL interpreter include files -----])
oldCPPFLAGS="$CPPFLAGS"
CPPFLAGS="$CPPFLAGS $PERL_INCLUDES"
AC_CHECK_HEADERS([EXTERN.h], [], AC_MSG_ERROR([Include file <EXTERN.h> not found!]))
AC_CHECK_HEADERS([perl.h], [], [AC_MSG_ERROR([Include file <perl.h> not found!]) enable_perl=no],
[#if HAVE_EXTERN_H
# include <EXTERN.h>
#endif])
AC_CHECK_HEADERS([XSUB.h], [], AC_MSG_ERROR([Include file <XSUB.h> not found!]))
CPPFLAGS="$oldCPPFLAGS"

# Checks for typedefs, structures, and compiler characteristics.
AC_TYPE_SIZE_T
AC_TYPE_SSIZE_T
AC_TYPE_UINT64_T

# Checks for library functions.
AC_FUNC_MALLOC
AC_FUNC_REALLOC
AC_CHECK_FUNCS([memset setlocale strndup])

# --- Hardening section, based on http://mainisusuallyafunction.blogspot.mx/2012/05/automatic-binary-hardening-with.html by Keegan McAllister
#  We use the same hardening flags for C and C++. We must check that each flag
#  is supported by both compilers.
AC_DEFUN([check_cc_flag],
	[AX_CHECK_COMPILE_FLAG([$1], [$2], [$3], [-Werror $4])])
AC_DEFUN([check_link_flag],
	[AX_CHECK_LINK_FLAG([$1], [$2], [$3], [-Werror $4])])
AC_ARG_ENABLE([HARDENING],
	[  --disable-HARDENING			disable compiler and linker hardening paramters (for testing; NOT RECOMMENDED!)],
	[HARDEN="no"],
	[HARDEN="yes"])
HARDEN_CFLAGS=""
HARDEN_LDFLAGS=""
if test $HARDEN == 'yes' ; then
	AC_MSG_NOTICE([ ----- Looking for supported hardening parameters -----])
	check_cc_flag([-fwrapv], [HARDEN_CFLAGS="$HARDEN_CFLAGS -fwrapv"], [], [-fwrapv])
	check_cc_flag([-fno-strict-overflow], [HARDEN_CFLAGS="$HARDEN_CFLAGS -fno-strict-overflow"], [], [-fno-strict-overflow])
	check_cc_flag([-fno-strict-aliasing], [HARDEN_CFLAGS="$HARDEN_CFLAGS -fno-strict-aliasing"], [], [-fno-strict-aliasing])
	# This one will likely succeed, even on platforms where it does nothing.
	check_cc_flag([-D_FORTIFY_SOURCE=2], [HARDEN_CFLAGS="$HARDEN_CFLAGS -D_FORTIFY_SOURCE=2"], [], [-D_FORTIFY_SOURCE=2])
	check_cc_flag([-fstack-protector-all],
		[check_link_flag([-fstack-protector-all], [HARDEN_CFLAGS="$HARDEN_CFLAGS -fstack-protector-all"
			check_cc_flag([-Wstack-protector], [HARDEN_CFLAGS="$HARDEN_CFLAGS -Wstack-protector"],
				[], [-fstack-protector-all])
		check_cc_flag([--param ssp-buffer-size=1], [HARDEN_CFLAGS="$HARDEN_CFLAGS --param ssp-buffer-size=1"],
		[], [-fstack-protector-all])])])
	# At the link step, we might want -pie (GCC) or -Wl,-pie (Clang on OS X)
	# The linker checks also compile code, so we need to include -fPIE as well.
	check_cc_flag([-fPIE],
		[check_link_flag([-fPIE -pie],
			[HARDEN_CFLAGS="$HARDEN_CFLAGS -fPIE"
			HARDEN_LDFLAGS="$HARDEN_LDFLAGS -pie"],
			[check_link_flag([-fPIE -Wl,-pie],
				[HARDEN_CFLAGS="$HARDEN_CFLAGS -fPIE"
				HARDEN_LDFLAGS="$HARDEN_LDFLAGS -Wl,-pie"])])])
	check_link_flag([-Wl,-z,relro],
		[HARDEN_LDFLAGS="$HARDEN_LDFLAGS -Wl,-z,relro"
	check_link_flag([-Wl,-z,now],
		[HARDEN_LDFLAGS="$HARDEN_LDFLAGS -Wl,-z,now"])])
fi
AC_SUBST([HARDEN_CFLAGS])
AC_SUBST([HARDEN_LDFLAGS])
# --- End of hardening section

# Set default cflags for Makefile.am
GENERAL_CFLAGS="-DERROR_LOG -DPURIFY -DSQLITE_SECURE_DELETE -Wall $PERL_CCOPTS"
RELEASE_CFLAGS="-s -DRELEASE"
DEBUG_CFLAGS="-g -DDEBUG"
AC_SUBST(GENERAL_CFLAGS)
AC_SUBST(PERL)

# Set default paths for installation
AC_SUBST([PREFIX])
if test $prefix == 'NONE' ; then
	PREFIX=/opt;
else
	PREFIX=$prefix;
fi
AC_SUBST([BINDIR], ["$PREFIX/cdse/bin"])
AC_SUBST([DATADIR], ["$PREFIX/cdse"])
AC_SUBST([SECUREDIR], ["$DATADIR/secureTmp"])
AC_ARG_ENABLE([DEBUG],
	[  --enable-DEBUG			enable DEBUG output to console (for testing; NOT RECOMMENDED!)],
	[ADDITIONAL_CFLAGS="$DEBUG_CFLAGS" compile_mode="DEBUG" TESTFILES="$DATADIR/testfiles"],
	[ADDITIONAL_CFLAGS="$RELEASE_CFLAGS" compile_mode="RELEASE" TESTFILES=''])
AC_SUBST(ADDITIONAL_CFLAGS)
AC_SUBST(TESTFILES)
AS_IF([test "$compile_mode" = DEBUG && test "$enable_HTTPS_STORAGE" = yes], [
    LIBS="-lexpat $LIBS"
    AC_MSG_CHECKING([for Expat])
    AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include <expat.h>]],
        [[XML_ParserFree(XML_ParserCreateNS(NULL, '|'));]])],
        [AC_MSG_RESULT([yes])], [AC_MSG_FAILURE([DEBUG HTTPS storage requires Expat development files])])
])
AC_ARG_ENABLE([SANITIZERS],
	[AS_HELP_STRING([--enable-SANITIZERS@<:@=address,undefined@:>@],
		[enable AddressSanitizer/UndefinedBehaviorSanitizer DEBUG build flags; accepted values: yes, address, undefined, address,undefined (default: no)])],
	[ENABLE_SANITIZERS="$enableval"],
	[ENABLE_SANITIZERS="no"])
SANITIZER_CFLAGS=""
SANITIZER_LDFLAGS=""
CDSE_SANITIZER_LIST="none"
AS_IF([test "x$ENABLE_SANITIZERS" != "xno"], [
	AS_IF([test "$compile_mode" != "DEBUG"],
		[AC_MSG_ERROR([--enable-SANITIZERS requires --enable-DEBUG])])
	case "$ENABLE_SANITIZERS" in
		yes)
			CDSE_SANITIZER_LIST="address,undefined"
			;;
		address|undefined|address,undefined|undefined,address)
			CDSE_SANITIZER_LIST="$ENABLE_SANITIZERS"
			;;
		*)
			AC_MSG_ERROR([unsupported --enable-SANITIZERS value: $ENABLE_SANITIZERS])
			;;
	esac
	AC_MSG_NOTICE([ ----- Looking for supported sanitizer parameters: $CDSE_SANITIZER_LIST -----])
	check_cc_flag([-fsanitize=$CDSE_SANITIZER_LIST],
		[SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fsanitize=$CDSE_SANITIZER_LIST"],
		[AC_MSG_ERROR([compiler does not support -fsanitize=$CDSE_SANITIZER_LIST])],
		[-fsanitize=$CDSE_SANITIZER_LIST])
	check_link_flag([-fsanitize=$CDSE_SANITIZER_LIST],
		[SANITIZER_LDFLAGS="$SANITIZER_LDFLAGS -fsanitize=$CDSE_SANITIZER_LIST"],
		[AC_MSG_ERROR([linker does not support -fsanitize=$CDSE_SANITIZER_LIST])],
		[-fsanitize=$CDSE_SANITIZER_LIST])
	check_cc_flag([-fno-omit-frame-pointer],
		[SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fno-omit-frame-pointer"], [],
		[-fno-omit-frame-pointer])
	check_cc_flag([-fno-sanitize-recover=undefined],
		[SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fno-sanitize-recover=undefined"], [],
		[-fno-sanitize-recover=undefined])
	check_cc_flag([-fsanitize-address-use-after-scope],
		[SANITIZER_CFLAGS="$SANITIZER_CFLAGS -fsanitize-address-use-after-scope"], [],
		[-fsanitize-address-use-after-scope])
])
AC_SUBST([SANITIZER_CFLAGS])
AC_SUBST([SANITIZER_LDFLAGS])
AC_ARG_ENABLE([TESTDATABASE],
	[  --enable-TESTDATABASE			copy TEST DATABASE files to Data directory],
	[TESTDB="$DATADIR"],
	[TESTDB=''])
AC_SUBST(TESTDB)
AC_ARG_ENABLE([BYPASSTLSAUTHINHTTP],
	[  --enable-BYPASSTLSAUTHINHTTP		Accepts sessions in HTTP when TLS authentication is used (for testing; NOT RECOMMENDED!)],
	[BYTLS=1],
	[BYTLS=0])
if test "$BYTLS" = "1" && test "$compile_mode" != "DEBUG"; then
	AC_MSG_ERROR([--enable-BYPASSTLSAUTHINHTTP requires --enable-DEBUG; HTTP TLS-auth bypass is test-only])
fi
AC_ARG_ENABLE([OLDPBKDF1],
	[  --enable-OLDPBKDF1			Uses PBKDF1 (i.e. PKCS5v1.5, compatible with openssl's command line tool) instead of PBKDF2 (for testing; NOT RECOMMENDED!)],
	[PBKDF=1],
	[PBKDF=2])
AC_ARG_WITH([max-threads],
	[AS_HELP_STRING([--with-max-threads=N],
		[Maximum number of simultaneous HTTP/HTTPS worker threads (default: 4)])],
	[CDSE_MAX_THREADS="$withval"],
	[CDSE_MAX_THREADS=4])
AC_ARG_ENABLE([HERRADURAKEX],
	[AS_HELP_STRING([--enable-HERRADURAKEX],
		[enable optional HerraduraKEx at-rest crypto provider checks (default: disabled)])],
	[ENABLE_HERRADURAKEX="$enableval"],
	[ENABLE_HERRADURAKEX="no"])
AC_ARG_WITH([herradurakex],
	[AS_HELP_STRING([--with-herradurakex=DIR],
		[root or include directory containing herradura.h for --enable-HERRADURAKEX])],
	[HERRADURAKEX_PATH="$withval"],
	[HERRADURAKEX_PATH=""])
HERRADURAKEX_CPPFLAGS=""
CDSE_ENABLE_HERRADURAKEX=0
CDSE_HERRADURAKEX_LEGACY_DUPLEX=0
AS_IF([test "x$HERRADURAKEX_PATH" != "x" && test "x$HERRADURAKEX_PATH" != "xno"],
	[ENABLE_HERRADURAKEX="yes"])
AS_IF([test "x$ENABLE_HERRADURAKEX" = "xyes"], [
	AC_MSG_NOTICE([ ----- Looking for optional HerraduraKEx include files -----])
	AS_IF([test "x$HERRADURAKEX_PATH" != "x" && test "x$HERRADURAKEX_PATH" != "xyes"], [
		AS_IF([test -f "$HERRADURAKEX_PATH/herradura.h"],
			[HERRADURAKEX_CPPFLAGS="-I$HERRADURAKEX_PATH"],
			[AS_IF([test -f "$HERRADURAKEX_PATH/include/herradura.h"],
				[HERRADURAKEX_CPPFLAGS="-I$HERRADURAKEX_PATH/include"],
				[AC_MSG_ERROR([herradura.h not found under --with-herradurakex path])])])
	])
	oldCPPFLAGS="$CPPFLAGS"
	CPPFLAGS="$CPPFLAGS $HERRADURAKEX_CPPFLAGS -I$srcdir"
	AC_CHECK_HEADERS([herradura.h], [],
		[AC_MSG_ERROR([--enable-HERRADURAKEX requires herradura.h])])
	AC_COMPILE_IFELSE(
		[AC_LANG_PROGRAM([[
#include <stdint.h>
#include <stddef.h>
#include <herradura.h>
#ifndef KEYBITS
# error "HerraduraKEx KEYBITS is not defined"
#endif
#ifndef KEYBYTES
# error "HerraduraKEx KEYBYTES is not defined"
#endif
		]], [[
#if KEYBITS != 256
# error "CaumeDSE expects HerraduraKEx KEYBITS to be 256"
#endif
#if KEYBYTES != 32
# error "CaumeDSE expects HerraduraKEx KEYBYTES to be 32"
#endif
typedef void (*cdse_hkx_seal)(const BitArray *, const BitArray *, const uint8_t *, size_t,
                            const uint8_t *, size_t, uint8_t *, uint8_t *);
typedef int (*cdse_hkx_open)(const BitArray *, const BitArray *, const uint8_t *, size_t,
                           const uint8_t *, size_t, const uint8_t *, uint8_t *);
_Static_assert(_Generic(&hske_nl_aead_encrypt, cdse_hkx_seal: 1, default: 0), "HSKE-NL-A1 seal signature");
_Static_assert(_Generic(&hske_nl_aead_decrypt, cdse_hkx_open: 1, default: 0), "HSKE-NL-A1 open signature");
_Static_assert(_Generic(&hske_nl_v2_duplex_encrypt, cdse_hkx_seal: 1, default: 0), "legacy duplex seal signature");
_Static_assert(_Generic(&hske_nl_v2_duplex_decrypt, cdse_hkx_open: 1, default: 0), "legacy duplex open signature");
return 0;
		]])],
		[CDSE_ENABLE_HERRADURAKEX=1],
		[AC_MSG_ERROR([herradura.h does not expose the expected 256-bit HSKE-NL AEAD API])])
	AC_MSG_CHECKING([HerraduraKEx HSKE-NL-A1 storage compatibility])
	AC_RUN_IFELSE([AC_LANG_SOURCE([[#include "TEST/herradura_compat_probe.c"]])],
		[AC_MSG_RESULT([yes])],
		[AC_MSG_ERROR([HerraduraKEx HSKE-NL-A1 known-answer compatibility probe failed for CDSE storage profile 1. Use a header that reproduces the stored format, such as the reviewed pre-v10 CI pin. Upstream v10 and later changed this format.])],
		[AC_MSG_ERROR([HerraduraKEx storage compatibility must be verified by a native build])])
	AC_MSG_CHECKING([HerraduraKEx legacy duplex read compatibility])
	AC_RUN_IFELSE([AC_LANG_SOURCE([[
#define CDSE_PROBE_LEGACY_DUPLEX 1
#include "TEST/herradura_compat_probe.c"
		]])],
		[CDSE_HERRADURAKEX_LEGACY_DUPLEX=1; AC_MSG_RESULT([yes, migration readback only])],
		[AC_MSG_RESULT([no, legacy duplex frames will be rejected])],
		[AC_MSG_ERROR([HerraduraKEx legacy duplex compatibility must be verified by a native build])])
	CPPFLAGS="$oldCPPFLAGS"
], [
	AS_IF([test "x$ENABLE_HERRADURAKEX" != "xno"],
		[AC_MSG_ERROR([unsupported --enable-HERRADURAKEX value: $ENABLE_HERRADURAKEX])])
])
AC_SUBST([HERRADURAKEX_CPPFLAGS])

# Set required configuration defines y config.h
AC_DEFINE_UNQUOTED([PATH_DATADIR], ["$DATADIR"], [Path for default data and system databases.])
AC_DEFINE_UNQUOTED([BYPASS_TLS_IN_HTTP], [$BYTLS], [Enables (1) or disables (0) bypassing TLS authentication when it is required and protocol is not a TLS/HTTPS session (e.g. when testing HTTP)])
AC_DEFINE_UNQUOTED([PBKDF1_OPENSSL_CLI_COMPATIBILITY], [$PBKDF], [Enables (1) or disables (2) Use of old Password Based Key Derivation Function (PKCS5v1.5)])
AC_DEFINE_UNQUOTED([CDSE_MAX_THREADS], [$CDSE_MAX_THREADS], [Maximum number of concurrent HTTP/HTTPS worker threads])
AC_DEFINE_UNQUOTED([CDSE_ENABLE_HERRADURAKEX], [$CDSE_ENABLE_HERRADURAKEX], [Enables (1) or disables (0) optional HerraduraKEx at-rest crypto provider integration])
AC_DEFINE_UNQUOTED([CDSE_HERRADURAKEX_LEGACY_DUPLEX], [$CDSE_HERRADURAKEX_LEGACY_DUPLEX], [Supplied HerraduraKEx header reproduces the legacy duplex storage vector])

AC_CONFIG_FILES([Makefile])
AC_OUTPUT

echo \
"-------------------------------------------------
 ${PACKAGE_NAME} Version ${PACKAGE_VERSION}
 Installation directories:
 	Prefix: 	'${PREFIX}'.
	Binaries: 	'${BINDIR}'.
	Data: 		'${DATADIR}'.
	Test files:	'${TESTFILES}'
	Test database: 	'${TESTDB}'
 Build parameters:
	Compiler: 	'${CC}'
	CPPFLAGS:	'${CPPFLAGS}'
	CFLAGS:		'${CFLAGS}'
	DEFAULT FLAGS: 	'${GENERAL_CFLAGS}'
	CUSTOM FLAGS	'${ADDITIONAL_CFLAGS}'
 Hardening parameters:
	Compiler:	'${HARDEN_CFLAGS}'
	Linker:		'${HARDEN_LDFLAGS}'
 Package features:
	Build mode: 	'${compile_mode}'
	Max threads:	'${CDSE_MAX_THREADS}'
	HerraduraKEx:	'${CDSE_ENABLE_HERRADURAKEX}'
	Sanitizers:	'${CDSE_SANITIZER_LIST}'

 Now type 'make @<:@<target>@:>@' where the optional <target> is:
     all                - build all binaries
     install            - install everything
--------------------------------------------------"
