
undefined8 FUN_140004adc(longlong *param_1,longlong *param_2,longlong param_3)

{
  char cVar1;
  bool bVar2;
  longlong lVar3;
  
  lVar3 = *param_2;
  do {
    if (*param_1 != lVar3) {
      ClearExclusiveLocal();
      *param_2 = *param_1;
      return 0;
    }
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar2) {
      *param_1 = param_3;
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  return 1;
}

