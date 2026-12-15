/* Linked into every upstream testsuite program built for mayhem/test.sh: when
 * main() returns (or the test calls exit()), print a completion marker. A
 * test that aborts on a failed CHECK, or a program neutered before main()
 * runs, prints no marker, so test.sh counts it as failed. */
#include <stdio.h>
#include <stdlib.h>

static void libffi_test_done(void) {
  fflush(stdout);
  fputs("\nLIBFFI_TEST_COMPLETED\n", stdout);
  fflush(stdout);
}

__attribute__((constructor)) static void libffi_test_register(void) {
  atexit(libffi_test_done);
}
