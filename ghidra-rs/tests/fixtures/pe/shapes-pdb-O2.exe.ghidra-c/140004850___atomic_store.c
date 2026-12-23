
undefined1 __cdecl __atomic_store(uint param_1,uchar *param_2,uchar *param_3,int param_4)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulonglong uVar3;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_2 & 0x1f8);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  if (param_1 != 0) {
    uVar3 = 0;
    do {
      param_2[uVar3] = param_3[uVar3];
      uVar3 = uVar3 + 1;
    } while (uVar3 < param_1);
  }
  *pcVar1 = Unlocked;
  return (char)pcVar1;
}

