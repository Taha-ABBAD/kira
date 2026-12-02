#!/bin/sh
# Valgrind constant-time check in Docker. Run from impl/: sh ct/run.sh
# Builds ct_check with -DKIRA_CT_TEST at -O2 and -O3 (gcc, Linux) and runs it
# under memcheck; exit status 0 iff no secret-dependent branch or index.
set -e
docker build -q -t kira-ct ct >/dev/null
docker run --rm -v "$PWD":/w kira-ct sh -c '
  set -e
  gcc --version | head -1; valgrind --version
  for O in -O2 -O3; do
    rm -rf build-ct
    make -s BUILD=build-ct CC=gcc CFLAGS="$O -g" EXTRA_CFLAGS=-DKIRA_CT_TEST build-ct/ct_check
    echo "== ct_check $O"
    valgrind --tool=memcheck --error-exitcode=1 --track-origins=yes \
      --suppressions=ct/openssl.supp --gen-suppressions=no -q build-ct/ct_check
  done
  rm -rf build-ct'
echo "constant-time check: clean"
