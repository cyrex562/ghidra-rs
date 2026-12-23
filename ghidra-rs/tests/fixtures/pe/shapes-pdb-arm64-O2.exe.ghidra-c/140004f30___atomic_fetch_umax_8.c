
ulong64 __atomic_fetch_umax_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  ulong64 uVar1;
  char cVar2;
  bool bVar3;
  ulong64 uVar4;
  
  do {
    uVar4 = *param_1;
    uVar1 = uVar4;
    if (uVar4 <= param_2) {
      uVar1 = param_2;
    }
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar3) {
      *param_1 = uVar1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0');
  return uVar4;
}

