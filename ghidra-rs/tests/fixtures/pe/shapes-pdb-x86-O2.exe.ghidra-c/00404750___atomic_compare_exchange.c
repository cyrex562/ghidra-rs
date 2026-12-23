
int __cdecl
__atomic_compare_exchange
          (uint param_1,uchar *param_2,uchar *param_3,uchar *param_4,int param_5,int param_6)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  uint uVar3;
  int iVar4;
  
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
      if (param_3[uVar3] != param_2[uVar3]) {
        if (param_1 == 0) {
          iVar4 = 0;
        }
        else {
          iVar4 = 0;
          uVar3 = 0;
          do {
            param_3[uVar3] = param_2[uVar3];
            uVar3 = uVar3 + 1;
          } while (uVar3 < param_1);
        }
        goto LAB_004047f3;
      }
      uVar3 = uVar3 + 1;
    } while (param_1 != uVar3);
  }
  iVar4 = 1;
  if (param_1 != 0) {
    uVar3 = 0;
    do {
      param_2[uVar3] = param_4[uVar3];
      uVar3 = uVar3 + 1;
    } while (uVar3 < param_1);
  }
LAB_004047f3:
  *pcVar1 = Unlocked;
  return iVar4;
}

