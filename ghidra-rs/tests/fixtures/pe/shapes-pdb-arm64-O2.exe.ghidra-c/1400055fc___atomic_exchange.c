
undefined1 __atomic_exchange(uint param_1,uchar *param_2,uchar *param_3,uchar *param_4,int param_5)

{
  compiler_rt_atomics_SpinlockTable_Spinlock *pcVar1;
  char cVar2;
  bool bVar3;
  ulonglong uVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar5;
  ulonglong uVar6;
  
  pcVar1 = spinlocks.list + ((ulonglong)param_2 >> 3 & 0x3f);
  do {
    cVar5 = pcVar1->v;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      pcVar1->v = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar5 != Unlocked);
  if (param_1 != 0) {
    uVar6 = 0;
    uVar4 = (ulonglong)param_1;
    do {
      param_4[uVar6] = param_2[uVar6];
      uVar6 = uVar6 + 1;
    } while (uVar6 < uVar4);
    if (uVar4 != 0) {
      uVar6 = 0;
      do {
        param_2[uVar6] = param_3[uVar6];
        uVar6 = uVar6 + 1;
      } while (uVar6 < uVar4);
    }
  }
  pcVar1->v = Unlocked;
  return (char)param_1;
}

