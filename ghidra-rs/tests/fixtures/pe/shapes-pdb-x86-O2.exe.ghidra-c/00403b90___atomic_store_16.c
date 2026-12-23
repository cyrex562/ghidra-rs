
undefined1 __cdecl __atomic_store_16(ulong128 *param_1,ulong128 param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  undefined4 in_stack_00000008;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  *(undefined4 *)((int)param_1 + 8) = param_2._4_4_;
  *(undefined4 *)param_1 = in_stack_00000008;
  *(undefined4 *)((int)param_1 + 4) = (undefined4)param_2;
  *(undefined4 *)((int)param_1 + 0xc) = param_2._8_4_;
  *pcVar1 = Unlocked;
  return SUB161((undefined1  [16])param_2 >> 0x40,0);
}

