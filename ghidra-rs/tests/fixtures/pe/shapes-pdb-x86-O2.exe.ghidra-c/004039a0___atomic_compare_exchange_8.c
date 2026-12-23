
int __cdecl
__atomic_compare_exchange_8
          (ulong64 *param_1,ulong64 *param_2,ulong64 param_3,int param_4,int param_5)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  int iVar3;
  int iVar4;
  bool bVar5;
  bool bVar6;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)param_1 & 0x1f8) * 2;
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  iVar3 = *(int *)((int)param_1 + 4);
  iVar4 = (int)*param_1;
  bVar5 = (int)*param_2 != iVar4;
  bVar6 = *(int *)((int)param_2 + 4) != iVar3;
  if (bVar5 || bVar6) {
    *(int *)((int)param_2 + 4) = iVar3;
    *(int *)param_2 = iVar4;
  }
  else {
    *param_1 = param_3;
  }
  *pcVar1 = Unlocked;
  return (uint)(!bVar5 && !bVar6);
}

