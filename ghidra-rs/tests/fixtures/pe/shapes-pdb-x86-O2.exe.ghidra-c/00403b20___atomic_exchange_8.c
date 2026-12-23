
ulong64 __cdecl __atomic_exchange_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  undefined4 uVar3;
  ulong64 uVar4;
  undefined4 in_stack_00000008;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar4 = *param_1;
  *(undefined4 *)param_1 = in_stack_00000008;
  uVar3 = *(undefined4 *)((int)param_1 + 4);
  *(undefined4 *)((int)param_1 + 4) = (undefined4)param_2;
  *pcVar1 = Unlocked;
  return CONCAT44(uVar3,(int)uVar4);
}

