
void exit(int code)

{
  dummy();
  libc_exit_fini();
  __stdio_exit();
                    /* WARNING: Subroutine does not return */
  _Exit(code);
}

