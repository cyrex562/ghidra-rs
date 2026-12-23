
ulong128 __atomic_fetch_umin_16(ulong128 *param_1,ulong128 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  ulonglong uVar2;
  char cVar3;
  bool bVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar7;
  
  pcVar1 = &spinlocks.list[0].v + ((ulonglong)param_1 & 0x1f0);
  do {
    cVar7 = *pcVar1;
    cVar3 = '\x01';
    bVar4 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar4) {
      *pcVar1 = Locked;
      cVar3 = ExclusiveMonitorsStatus();
    }
  } while (cVar3 != '\0' || cVar7 != Unlocked);
  auVar5 = (undefined1  [16])*param_1;
  uVar2 = ~SUB168((undefined1  [16])param_2 >> 0x40,0);
  auVar6 = (undefined1  [16])*param_1;
  if (CARRY8(*(ulonglong *)((longlong)param_1 + 8),uVar2) ||
      CARRY8(*(ulonglong *)((longlong)param_1 + 8) + uVar2,
             (ulonglong)((ulonglong)param_2 <= (ulonglong)*param_1))) {
    auVar6 = (undefined1  [16])param_2;
  }
  *param_1 = (ulong128)auVar6;
  *pcVar1 = Unlocked;
  return (ulong128)auVar5;
}

