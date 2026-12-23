
int __cdecl
__atomic_compare_exchange
          (uint param_1,uchar *param_2,uchar *param_3,uchar *param_4,int param_5,int param_6)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_2 & 0x1f8);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar5 = (ulonglong)param_1;
  if (param_1 != 0) {
    uVar4 = 0;
    do {
      if (param_3[uVar4] != param_2[uVar4]) {
        iVar3 = 0;
        if (uVar5 != 0) {
          uVar4 = 0;
          do {
            param_3[uVar4] = param_2[uVar4];
            uVar4 = uVar4 + 1;
          } while (uVar4 < uVar5);
        }
        goto LAB_140010ec2;
      }
      uVar4 = uVar4 + 1;
    } while (uVar5 != uVar4);
  }
  iVar3 = 1;
  if (uVar5 != 0) {
    uVar4 = 0;
    do {
      param_2[uVar4] = param_4[uVar4];
      uVar4 = uVar4 + 1;
    } while (uVar4 < uVar5);
  }
LAB_140010ec2:
  *pcVar1 = Unlocked;
  return iVar3;
}

