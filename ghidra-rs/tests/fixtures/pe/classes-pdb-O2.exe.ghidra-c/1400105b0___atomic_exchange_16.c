
ulong128 * __cdecl
__atomic_exchange_16
          (ulong128 *__return_storage_ptr__,ulong128 *param_1,ulong128 *param_2,int param_3)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  ulong128 *puVar3;
  undefined8 uVar4;
  
  puVar3 = *(ulong128 **)param_1;
  uVar4 = *(undefined8 *)((longlong)param_1 + 8);
  pcVar1 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  *(undefined8 *)((longlong)__return_storage_ptr__ + 8) = uVar4;
  *(ulong128 **)__return_storage_ptr__ = puVar3;
  *pcVar1 = Unlocked;
  return puVar3;
}

