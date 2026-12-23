
uchar __cdecl
__atomic_exchange(uint param_1,uchar *param_2,uchar *param_3,uchar *param_4,int param_5)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  uchar in_AL;
  uint uVar3;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_2 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  if (param_1 != 0) {
    uVar3 = 0;
    do {
      in_AL = param_2[uVar3];
      param_4[uVar3] = in_AL;
      uVar3 = uVar3 + 1;
    } while (uVar3 < param_1);
  }
  if (param_1 != 0) {
    uVar3 = 0;
    do {
      in_AL = param_3[uVar3];
      param_2[uVar3] = in_AL;
      uVar3 = uVar3 + 1;
    } while (uVar3 < param_1);
  }
  *pcVar1 = Unlocked;
  return in_AL;
}

