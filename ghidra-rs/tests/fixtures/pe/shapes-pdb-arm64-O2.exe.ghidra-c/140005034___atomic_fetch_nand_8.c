
ulong64 __atomic_fetch_nand_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  char cVar1;
  bool bVar2;
  ulonglong uVar3;
  
  do {
    uVar3 = *param_1;
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(param_1,0x10);
    if (bVar2) {
      *param_1 = ~(uVar3 & param_2);
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  return uVar3;
}

