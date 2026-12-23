
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::__terminate(terminate_handler func)

{
  (*func)();
                    /* WARNING: Subroutine does not return */
  __abort_message("terminate_handler unexpectedly returned");
}

