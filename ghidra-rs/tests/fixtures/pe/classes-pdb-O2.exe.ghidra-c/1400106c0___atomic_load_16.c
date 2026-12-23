
ulong128 * __cdecl __atomic_load_16(ulong128 *__return_storage_ptr__,ulong128 *param_1,int param_2)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  
  pcVar1 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f0);
  do {
    LOCK();
    cVar2 = *pcVar1;
    *pcVar1 = Locked;
    UNLOCK();
  } while (cVar2 != Unlocked);
  *pcVar1 = Unlocked;
  return (ulong128 *)pcVar1;
}

