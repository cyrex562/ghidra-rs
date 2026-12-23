
ulong128 __atomic_fetch_umax_16(ulong128 *param_1,ulong128 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  char cVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  ulonglong uVar6;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar7;
  
  uVar6 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  pcVar1 = &spinlocks.list[0].v + ((ulonglong)param_1 & 0x1f0);
  do {
    cVar7 = *pcVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(pcVar1,0x10);
    if (bVar3) {
      *pcVar1 = Locked;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || cVar7 != Unlocked);
  auVar4 = (undefined1  [16])*param_1;
  auVar5 = (undefined1  [16])*param_1;
  if (CARRY8(uVar6,~*(ulonglong *)((longlong)param_1 + 8)) ||
      CARRY8(uVar6 + ~*(ulonglong *)((longlong)param_1 + 8),
             (ulonglong)((ulonglong)*param_1 <= (ulonglong)param_2))) {
    auVar5 = (undefined1  [16])param_2;
  }
  *param_1 = (ulong128)auVar5;
  *pcVar1 = Unlocked;
  return (ulong128)auVar4;
}

