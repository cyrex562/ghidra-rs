
ulong128 * __cdecl
__atomic_fetch_umax_16
          (ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulong128 *puVar3;
  ulong128 *puVar4;
  ulong128 uVar5;
  ulonglong uVar6;
  
  uVar5 = *param_1;
  puVar3 = *(ulong128 **)((longlong)param_1 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  puVar4 = *(ulong128 **)((longlong)__return_storage_ptr__ + 8);
  uVar6 = (ulonglong)uVar5;
  if (puVar3 < puVar4 ||
      (ulonglong)((longlong)puVar3 - (longlong)puVar4) <
      (ulonglong)((ulonglong)uVar5 < (ulonglong)*__return_storage_ptr__)) {
    uVar6 = (ulonglong)*__return_storage_ptr__;
    puVar3 = puVar4;
  }
  *(ulonglong *)__return_storage_ptr__ = uVar6;
  *(ulong128 **)((longlong)__return_storage_ptr__ + 8) = puVar3;
  *pcVar1 = Unlocked;
  return puVar3;
}

