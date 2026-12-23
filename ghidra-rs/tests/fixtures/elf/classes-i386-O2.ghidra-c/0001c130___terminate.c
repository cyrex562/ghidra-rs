
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::__terminate(terminate_handler func)

{
                    /* try { // try from 0001c141 to 0001c151 has its CatchHandler @ 0001c152 */
  (*func)();
                    /* WARNING: Subroutine does not return */
  __abort_message("terminate_handler unexpectedly returned");
}

