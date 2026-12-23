
int __atomic_compare_exchange_4(uint *param_1,uint *param_2,uint param_3,int param_4,int param_5)

{
  uint uVar1;
  char cVar2;
  bool bVar3;
  
  uVar1 = *param_2;
  do {
    if (*param_1 != uVar1) {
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

