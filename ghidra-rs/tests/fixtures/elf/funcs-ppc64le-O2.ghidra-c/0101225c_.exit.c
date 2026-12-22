
void _exit(int code)

{
                    /* local function entry for global function exit at {@address 01012254} */
  dummy();
  ___libc_exit_fini();
  ___stdio_exit_needed();
                    /* WARNING: Subroutine does not return */
  _Exit(code);
}

