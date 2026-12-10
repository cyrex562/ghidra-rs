
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::__unexpected(unexpected_handler func)

{
  (*func)();
                    /* WARNING: Subroutine does not return */
  __abort_message("unexpected_handler unexpectedly returned");
}

