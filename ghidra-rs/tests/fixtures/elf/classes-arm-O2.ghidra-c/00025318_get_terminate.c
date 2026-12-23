
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

terminate_handler std::get_terminate(void)

{
  DataMemoryBarrier(0xb);
  return __cxa_terminate_handler;
}

