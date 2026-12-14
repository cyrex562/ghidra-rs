
void __atomic_store_8(u64 *dst,u64 value)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar2;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  pcVar2 = &spinlocks.list[0].v + ((uint)dst & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar2;
    *pcVar2 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  *dst = value;
  SYNC(0);
  *pcVar2 = Unlocked;
  return;
}

