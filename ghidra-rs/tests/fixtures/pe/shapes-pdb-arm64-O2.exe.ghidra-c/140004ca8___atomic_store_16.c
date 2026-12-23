
undefined1 __atomic_store_16(ulong128 *param_1,ulong128 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  char cVar2;
  bool bVar3;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar4;
  
  pcVar1 = &spinlocks.list[0].v + ((ulonglong)param_1 & 0x1f0);
  do {
    cVar4 = *pcVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      *pcVar1 = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar4 != Unlocked);
  *param_1 = param_2;
  *pcVar1 = Unlocked;
  return (char)param_1;
}

