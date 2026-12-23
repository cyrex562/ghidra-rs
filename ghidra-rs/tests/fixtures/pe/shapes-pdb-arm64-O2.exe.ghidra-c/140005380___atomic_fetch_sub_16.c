
ulong128 __atomic_fetch_sub_16(ulong128 *param_1,ulong128 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  char cVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  ulong128 uVar5;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar6;
  
  pcVar1 = &spinlocks.list[0].v + ((ulonglong)param_1 & 0x1f0);
  do {
    cVar6 = *pcVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      *pcVar1 = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar6 != Unlocked);
  uVar5 = *param_1;
  auVar4 = (undefined1  [16])*param_1;
  *(ulonglong *)param_1 = (ulonglong)uVar5 - (ulonglong)param_2;
  *(ulonglong *)((longlong)param_1 + 8) =
       *(longlong *)((longlong)param_1 + 8) -
       (SUB168((undefined1  [16])param_2 >> 0x40,0) +
       (ulonglong)((ulonglong)uVar5 < (ulonglong)param_2));
  *pcVar1 = Unlocked;
  return (ulong128)auVar4;
}

