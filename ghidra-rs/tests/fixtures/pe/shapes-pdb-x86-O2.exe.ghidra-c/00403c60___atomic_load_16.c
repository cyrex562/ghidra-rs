
undefined1 __cdecl __atomic_load_16(ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  ulong128 uVar6;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_2 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar6 = *param_2;
  uVar3 = *(undefined4 *)((int)param_2 + 4);
  uVar4 = *(undefined4 *)((int)param_2 + 8);
  uVar5 = *(undefined4 *)((int)param_2 + 0xc);
  *pcVar1 = Unlocked;
  *(undefined4 *)((int)param_1 + 0xc) = uVar5;
  *(undefined4 *)((int)param_1 + 8) = uVar4;
  *(undefined4 *)((int)param_1 + 4) = uVar3;
  *(int *)param_1 = (int)uVar6;
  return (char)param_1;
}

