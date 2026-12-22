dnl Process this file with autoconf to produce a configure script.
dnl
dnl Copyright (C) 2026 Chris Burdess <dog@gnu.org>
dnl
dnl This file is part of quickstep.
dnl
dnl quickstep is free software: you can redistribute it and/or modify it
dnl under the terms of the GNU General Public License as published
dnl by the Free Software Foundation, either version 3 of the License, or
dnl (at your option) any later version.
dnl
dnl quickstep is distributed in the hope that it will be useful, but
dnl WITHOUT ANY WARRANTY; without even the implied warranty of
dnl MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
dnl General Public License for more details.
dnl
dnl You should have received a copy of the GNU General Public
dnl License along with this program.  If not, see
dnl <https://www.gnu.org/licenses/>.

AC_PREREQ([2.71])
AC_INIT([quickstep], [0.0.4], [dog@gnu.org], [quickstep],
        [https://www.gnu.org/software/quickstep/])
AC_CONFIG_SRCDIR([src/varint.c])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIRS([m4])
AC_CONFIG_HEADERS([config.h])

dnl "gnu" strictness (the default) is what a GNU package must have: it
dnl has automake itself refuse a "make dist" that is missing README,
dnl INSTALL, NEWS, AUTHORS, ChangeLog or COPYING.
AM_INIT_AUTOMAKE([1.16 -Wall -Werror subdir-objects
                  color-tests parallel-tests])
AM_SILENT_RULES([yes])

AC_PROG_CC
AC_USE_SYSTEM_EXTENSIONS

dnl quickstep is written in ISO C99 and is built with -std=c99 so that
dnl nothing newer sneaks in.  Fail early if the compiler cannot do it.
AC_MSG_CHECKING([whether $CC supports -std=c99])
gq_save_CFLAGS=$CFLAGS
CFLAGS="$CFLAGS -std=c99"
AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
#if !defined __STDC_VERSION__ || __STDC_VERSION__ != 199901L
# error not C99
#endif
]])],
  [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   AC_MSG_ERROR([a C99 compiler is required])])
CFLAGS=$gq_save_CFLAGS
STD_CFLAGS=-std=c99
AC_SUBST([STD_CFLAGS])
AM_PROG_AR
LT_INIT([win32-dll])

dnl Libtool interface versioning: current:revision:age.  Bump per the
dnl libtool manual before each release.
LIBQUICKSTEP_LTVERSION=0:0:0
AC_SUBST([LIBQUICKSTEP_LTVERSION])

dnl Message translation with GNU gettext.  The library is a plain
dnl consumer of the system gettext (glibc or an installed libintl).
AM_GNU_GETTEXT([external])
AM_GNU_GETTEXT_VERSION([0.21])

PKG_PROG_PKG_CONFIG

dnl The crypto backend.  The library never implements a cipher, hash, KEM or
dnl signature scheme itself: everything it asks of a crypto library is named
dnl in src/backend.h, and one file implements that header for one library
dnl (src/be_NAME.c).  --with-crypto picks the library for the primitives;
dnl --with-x509 picks the one for certificates, keys and chain validation.
dnl A backend that does both (an OpenSSL-style library) is one choice of
dnl each.  Adding one means adding a case here and a file to src/.
AC_ARG_WITH([crypto],
  [AS_HELP_STRING([--with-crypto=LIB],
     [crypto library for hashes, ciphers, key exchange and ML-DSA:
      gcrypt @<:@default=gcrypt@:>@])],
  [], [with_crypto=gcrypt])
AS_CASE([$with_crypto],
  [gcrypt],
    [dnl 1.12.0 is the first release whose ML-KEM is the final FIPS 203
     dnl (1.11 has the initial public draft, which RFC 10024's hybrid groups
     dnl do not interoperate with), and it adds ML-DSA.
     PKG_CHECK_MODULES([LIBGCRYPT], [libgcrypt >= 1.12.0],
       [], [AC_MSG_ERROR([libgcrypt >= 1.12.0 is required])])
     AC_DEFINE([GQ_CRYPTO_GCRYPT], [1],
       [Define if the crypto backend is libgcrypt])],
  [AC_MSG_ERROR([unknown crypto backend '$with_crypto' (known: gcrypt)])])
AM_CONDITIONAL([CRYPTO_GCRYPT], [test "x$with_crypto" = xgcrypt])

dnl Certificate loading, signatures with certificate keys and path
dnl validation (src/sign.c, src/trust.c).
AC_ARG_WITH([x509],
  [AS_HELP_STRING([--with-x509=LIB],
     [library for X.509 keys, signatures and validation:
      gnutls, or no for none @<:@default=gnutls@:>@])],
  [], [with_x509=gnutls])
AS_CASE([$with_x509],
  [gnutls],
    [PKG_CHECK_MODULES([GNUTLS], [gnutls >= 3.8.0],
       [AC_DEFINE([HAVE_X509], [1], [Define if an X.509 backend is built])
        dnl ML-DSA arrived in GnuTLS after 3.8.0 (Ubuntu 24.04 has 3.8.3).
        dnl Without its enumerators GnuTLS's own ML-DSA is not used; the
        dnl crypto backend's (src/mldsa.c) does not depend on them.
        gq_save_CPPFLAGS=$CPPFLAGS
        CPPFLAGS="$CPPFLAGS $GNUTLS_CFLAGS"
        AC_CHECK_DECLS([GNUTLS_PK_MLDSA65, GNUTLS_SIGN_MLDSA65,
                       GNUTLS_PKCS_MLDSA_SEED, GNUTLS_PKCS_MLDSA_EXPANDED],
                       [], [],
                       [[#include <gnutls/gnutls.h>
#include <gnutls/x509.h>]])
        CPPFLAGS=$gq_save_CPPFLAGS],
       [AC_MSG_ERROR([GnuTLS >= 3.8.0 not found; use --with-x509=no to build without certificate validation])])
     dnl The tests and interop programs build their certificates with
     dnl GnuTLS, so they need it whichever backend the library uses.
     AC_DEFINE([HAVE_GNUTLS], [1], [Define if GnuTLS is available to the tests])],
  [no], [],
  [AC_MSG_ERROR([unknown X.509 backend '$with_x509' (known: gnutls, no)])])
GNUTLS_PC_REQUIRES=
AS_IF([test "x$with_x509" = xgnutls], [GNUTLS_PC_REQUIRES=gnutls])
AC_SUBST([GNUTLS_PC_REQUIRES])
AM_CONDITIONAL([X509_GNUTLS], [test "x$with_x509" = xgnutls])
AM_CONDITIONAL([HAVE_X509], [test "x$with_x509" != xno])
AM_CONDITIONAL([HAVE_GNUTLS], [test "x$with_x509" = xgnutls])

dnl Certificate compression (RFC 8879).  The algorithms are other people's
dnl libraries and are optional: an endpoint offers and uses only those built
dnl in, and with none it does not offer the extension at all.  The default
dnl is every one that is found; a list asks for exactly those and fails if
dnl one is missing.  zstd is not done.
AC_ARG_WITH([compression],
  [AS_HELP_STRING([--with-compression=LIST],
     [certificate compression algorithms to build in (RFC 8879): a
      comma separated list of zlib and brotli, or no for none
      @<:@default=every one found@:>@])],
  [], [with_compression=auto])
gq_zlib=no
gq_brotli=no
AS_CASE([$with_compression],
  [auto],
    [PKG_CHECK_MODULES([ZLIB], [zlib], [gq_zlib=yes], [:])
     PKG_CHECK_MODULES([BROTLI], [libbrotlienc libbrotlidec], [gq_brotli=yes], [:])],
  [no], [],
  [gq_save_IFS=$IFS
   IFS=,
   for gq_alg in $with_compression; do
     case $gq_alg in
       zlib)
         PKG_CHECK_MODULES([ZLIB], [zlib], [gq_zlib=yes],
           [AC_MSG_ERROR([zlib was asked for with --with-compression and was not found])]) ;;
       brotli)
         PKG_CHECK_MODULES([BROTLI], [libbrotlienc libbrotlidec], [gq_brotli=yes],
           [AC_MSG_ERROR([Brotli was asked for with --with-compression and was not found])]) ;;
       *)
         AC_MSG_ERROR([unknown certificate compression algorithm '$gq_alg' (known: zlib, brotli)]) ;;
     esac
   done
   IFS=$gq_save_IFS])
AS_IF([test "x$gq_zlib" = xyes],
  [AC_DEFINE([GQ_HAVE_ZLIB], [1], [Define if zlib certificate compression is built in])])
AS_IF([test "x$gq_brotli" = xyes],
  [AC_DEFINE([GQ_HAVE_BROTLI], [1], [Define if Brotli certificate compression is built in])])
COMPRESSION_PC_REQUIRES=
AS_IF([test "x$gq_zlib" = xyes], [COMPRESSION_PC_REQUIRES="$COMPRESSION_PC_REQUIRES zlib"])
AS_IF([test "x$gq_brotli" = xyes],
  [COMPRESSION_PC_REQUIRES="$COMPRESSION_PC_REQUIRES libbrotlienc libbrotlidec"])
AC_SUBST([COMPRESSION_PC_REQUIRES])

dnl wolfSSL is an optional test dependency: an independent DTLS 1.3 peer for
dnl the interoperability tests (integration/interop-dtls.sh).  The library itself
dnl never uses it.
AC_ARG_WITH([wolfssl],
  [AS_HELP_STRING([--with-wolfssl],
     [build the DTLS 1.3 interoperability peer against wolfSSL @<:@default=check@:>@])],
  [], [with_wolfssl=check])
have_wolfssl=no
AS_IF([test "x$with_wolfssl" != xno],
  [PKG_CHECK_MODULES([WOLFSSL], [wolfssl],
     [have_wolfssl=yes],
     [AS_IF([test "x$with_wolfssl" = xyes],
        [AC_MSG_ERROR([wolfSSL not found])])])])
AM_CONDITIONAL([HAVE_WOLFSSL], [test "x$have_wolfssl" = xyes])

dnl Warnings.  quickstep is expected to build with zero warnings.
AC_ARG_ENABLE([warnings],
  [AS_HELP_STRING([--disable-warnings], [do not add extra compiler warnings])],
  [], [enable_warnings=yes])
WARN_CFLAGS=
AS_IF([test "x$enable_warnings" = xyes],
  [for flag in -Wall -Wextra -Wshadow -Wpointer-arith -Wstrict-prototypes \
               -Wmissing-prototypes -Wcast-qual -Wwrite-strings \
               -Wformat=2 -Wundef -pedantic; do
     GQ_CHECK_CFLAG([$flag])
   done])
AC_SUBST([WARN_CFLAGS])

AC_CONFIG_FILES([Makefile
                 src/Makefile
                 po/Makefile.in
                 doc/Makefile
                 tests/Makefile
                 integration/Makefile
                 quickstep.pc])
AC_OUTPUT
