
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

unexpected_handler std::set_unexpected(unexpected_handler func)

{
  code *pcVar1;
  char cVar2;
  bool bVar3;
  unexpected_handler p_Var4;
  
  pcVar1 = demangling_unexpected_handler;
  if (func != (unexpected_handler)0x0) {
    pcVar1 = func;
  }
  do {
    p_Var4 = __cxa_unexpected_handler;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(0x1070280,0x10);
    if (bVar3) {
      cVar2 = ExclusiveMonitorsStatus();
      __cxa_unexpected_handler = pcVar1;
    }
  } while (cVar2 != '\0');
  return p_Var4;
}

