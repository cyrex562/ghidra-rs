
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

new_handler std::set_new_handler(new_handler handler)

{
  char cVar1;
  bool bVar2;
  new_handler p_Var3;
  
  do {
    p_Var3 = __cxa_new_handler;
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(0x10702b8,0x10);
    if (bVar2) {
      cVar1 = ExclusiveMonitorsStatus();
      __cxa_new_handler = handler;
    }
  } while (cVar1 != '\0');
  return p_Var3;
}

