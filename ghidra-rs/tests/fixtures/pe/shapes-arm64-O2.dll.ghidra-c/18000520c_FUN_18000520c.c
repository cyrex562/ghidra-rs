
short FUN_18000520c(short *param_1,short param_2)

{
  short sVar1;
  char cVar2;
  bool bVar3;
  
  do {
    sVar1 = *param_1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar3) {
      *param_1 = sVar1 - param_2;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return sVar1;
}

