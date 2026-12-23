
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void std::__terminate(terminate_handler func)

{
                    /* try { // try from 0101b2c8 to 0101b2d7 has its CatchHandler @ 0101b2d8 */
  (*func)();
                    /* WARNING: Subroutine does not return */
  __abort_message("terminate_handler unexpectedly returned");
}

