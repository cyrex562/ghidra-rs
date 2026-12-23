
undefined1 __cdecl __atomic_store_16(ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  undefined8 uVar3;
  ulong128 uVar4;
  
  uVar4 = *param_2;
  uVar3 = *(undefined8 *)((longlong)param_2 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  *(longlong *)param_1 = (longlong)uVar4;
  *(undefined8 *)((longlong)param_1 + 8) = uVar3;
  *pcVar1 = Unlocked;
  return (char)uVar4;
}

