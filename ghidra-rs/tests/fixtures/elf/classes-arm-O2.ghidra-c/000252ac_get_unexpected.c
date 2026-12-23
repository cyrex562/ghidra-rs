
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

unexpected_handler std::get_unexpected(void)

{
  DataMemoryBarrier(0xb);
  return __cxa_unexpected_handler;
}

