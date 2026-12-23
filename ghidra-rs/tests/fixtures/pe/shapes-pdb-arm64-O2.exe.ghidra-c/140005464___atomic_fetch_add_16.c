
ulong128 __atomic_fetch_add_16(ulong128 *param_1,ulong128 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  char cVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar5;
  
  pcVar1 = &spinlocks.list[0].v + ((ulonglong)param_1 & 0x1f0);
  do {
    cVar5 = *pcVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      *pcVar1 = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar5 != Unlocked);
  auVar4 = (undefined1  [16])*param_1;
  *param_1 = (ulong128)((undefined1  [16])param_2 + (undefined1  [16])*param_1);
  *pcVar1 = Unlocked;
  return (ulong128)auVar4;
}

