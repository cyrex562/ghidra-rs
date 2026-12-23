
ulong128 * __cdecl
__atomic_fetch_add_16
          (ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulong128 *puVar3;
  longlong lVar4;
  ulong128 uVar5;
  
  puVar3 = *(ulong128 **)param_1;
  lVar4 = *(longlong *)((longlong)param_1 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  uVar5 = *__return_storage_ptr__;
  *(longlong *)__return_storage_ptr__ = (longlong)*__return_storage_ptr__ + (longlong)puVar3;
  *(longlong *)((longlong)__return_storage_ptr__ + 8) =
       *(longlong *)((longlong)__return_storage_ptr__ + 8) + lVar4 +
       (ulonglong)CARRY8((ulonglong)uVar5,(ulonglong)puVar3);
  *pcVar1 = Unlocked;
  return puVar3;
}

