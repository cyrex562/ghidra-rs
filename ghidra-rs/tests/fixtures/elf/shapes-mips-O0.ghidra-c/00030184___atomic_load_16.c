
u128 * __atomic_load_16(u128 *__return_storage_ptr__,u128 *src)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  u128 *puVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar3;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  pcVar3 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar3;
    *pcVar3 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  puVar2 = *(u128 **)__return_storage_ptr__;
  SYNC(0);
  *pcVar3 = Unlocked;
  return puVar2;
}

