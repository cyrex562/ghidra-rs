
undefined8 FUN_140004b1c(int *param_1,int *param_2,int param_3)

{
  int iVar1;
  char cVar2;
  bool bVar3;
  
  iVar1 = *param_2;
  do {
    if (*param_1 != iVar1) {
      ClearExclusiveLocal();
      *param_2 = *param_1;
      return 0;
    }
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar3) {
      *param_1 = param_3;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return 1;
}

