
void FUN_1400045c0(ulonglong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  char cVar2;
  bool bVar3;
  
  do {
    uVar1 = *param_1;
    if (*param_1 <= param_2) {
      uVar1 = param_2;
    }
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar3) {
      *param_1 = uVar1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return;
}

