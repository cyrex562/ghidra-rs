
ulong128 * __cdecl
__atomic_fetch_nand_16
          (ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulonglong uVar3;
  ulong128 uVar4;
  ulong128 *puVar5;
  
  uVar4 = *param_1;
  uVar3 = *(ulonglong *)((longlong)param_1 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  puVar5 = (ulong128 *)~(uVar3 & *(ulonglong *)((longlong)__return_storage_ptr__ + 8));
  *(ulonglong *)__return_storage_ptr__ = ~((ulonglong)uVar4 & (ulonglong)*__return_storage_ptr__);
  *(ulong128 **)((longlong)__return_storage_ptr__ + 8) = puVar5;
  *pcVar1 = Unlocked;
  return puVar5;
}

