
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

new_handler std::get_new_handler(void)

{
  DataMemoryBarrier(0xb);
  return __cxa_new_handler;
}

