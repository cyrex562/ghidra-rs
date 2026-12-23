
int __atomic_compare_exchange_16
              (ulong128 *param_1,ulong128 *param_2,ulong128 param_3,int param_4,int param_5)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar4;
  bool bVar5;
  bool bVar6;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar7;
  
  pcVar1 = &spinlocks.list[0].v + ((ulonglong)param_1 & 0x1f0);
  do {
    cVar7 = *pcVar1;
    cVar4 = '\x01';
    bVar5 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar5) {
      *pcVar1 = Locked;
      cVar4 = ExclusiveMonitorsStatus();
    }
  } while (cVar4 != '\0' || cVar7 != Unlocked);
  lVar2 = (longlong)*param_1;
  lVar3 = *(longlong *)((longlong)param_1 + 8);
  bVar5 = lVar3 != *(longlong *)((longlong)param_2 + 8);
  bVar6 = lVar2 != (longlong)*param_2;
  if (bVar5 || bVar6) {
    *(longlong *)param_2 = lVar2;
    *(longlong *)((longlong)param_2 + 8) = lVar3;
  }
  else {
    *param_1 = param_3;
  }
  *pcVar1 = Unlocked;
  return (int)(!bVar5 && !bVar6);
}

