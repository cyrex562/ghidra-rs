
int __atomic_compare_exchange_8
              (ulong64 *param_1,ulong64 *param_2,ulong64 param_3,int param_4,int param_5)

{
  char cVar1;
  bool bVar2;
  ulong64 uVar3;
  
  uVar3 = *param_2;
  do {
    if (*param_1 != uVar3) {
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

