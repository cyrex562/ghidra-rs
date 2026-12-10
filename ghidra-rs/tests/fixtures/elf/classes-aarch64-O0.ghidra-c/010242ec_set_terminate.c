
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

terminate_handler std::set_terminate(terminate_handler func)

{
  code *pcVar1;
  char cVar2;
  bool bVar3;
  terminate_handler p_Var4;
  
  pcVar1 = demangling_terminate_handler;
  if (func != (terminate_handler)0x0) {
    pcVar1 = func;
  }
  do {
    p_Var4 = __cxa_terminate_handler;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(0x1070278,0x10);
    if (bVar3) {
      cVar2 = ExclusiveMonitorsStatus();
      __cxa_terminate_handler = pcVar1;
    }
  } while (cVar2 != '\0');
  return p_Var4;
}

