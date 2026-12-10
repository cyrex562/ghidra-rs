
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::__terminate(terminate_handler func)

{
                    /* try { // try from 01024168 to 01024177 has its CatchHandler @ 01024178 */
  (*func)();
                    /* WARNING: Subroutine does not return */
  __abort_message("terminate_handler unexpectedly returned");
}

