
undefined1 __atomic_store(uint param_1,uchar *param_2,uchar *param_3,int param_4)

{
  compiler_rt_atomics_SpinlockTable_Spinlock *pcVar1;
  char cVar2;
  bool bVar3;
  ulonglong uVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar5;
  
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
    uVar4 = 0;
    do {
      param_2[uVar4] = param_3[uVar4];
      uVar4 = uVar4 + 1;
    } while (uVar4 < param_1);
  }
  pcVar1->v = Unlocked;
  return (char)param_1;
}

