
ushort __atomic_fetch_umax_2(ushort *param_1,ushort param_2,int param_3)

{
  ushort uVar1;
  ushort uVar2;
  char cVar3;
  bool bVar4;
  
  do {
    uVar2 = *param_1;
    uVar1 = uVar2;
    if (uVar2 <= param_2) {
      uVar1 = param_2;
    }
    cVar3 = '\x01';
    bVar4 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar4) {
      *param_1 = uVar1;
      cVar3 = ExclusiveMonitorsStatus();
    }
  } while (cVar3 != '\0');
  return uVar2;
}

