
ulong64 __cdecl __atomic_fetch_sub_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulong64 uVar3;
  ulong64 uVar4;
  uint in_stack_00000008;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar4 = *param_1;
  uVar3 = *param_1;
  *(uint *)param_1 = (uint)uVar4 - in_stack_00000008;
  *(uint *)((int)param_1 + 4) =
       (*(int *)((int)param_1 + 4) - (int)param_2) - (uint)((uint)uVar4 < in_stack_00000008);
  *pcVar1 = Unlocked;
  return uVar3;
}

