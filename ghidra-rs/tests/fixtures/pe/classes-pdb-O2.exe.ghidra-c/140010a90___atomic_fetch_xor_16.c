
ulong128 * __cdecl
__atomic_fetch_xor_16
          (ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulong128 *puVar3;
  ulonglong uVar4;
  
  puVar3 = *(ulong128 **)param_1;
  uVar4 = *(ulonglong *)((longlong)param_1 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  *(ulonglong *)__return_storage_ptr__ = (ulonglong)*__return_storage_ptr__ ^ (ulonglong)puVar3;
  *(ulonglong *)((longlong)__return_storage_ptr__ + 8) =
       *(ulonglong *)((longlong)__return_storage_ptr__ + 8) ^ uVar4;
  *pcVar1 = Unlocked;
  return puVar3;
}

