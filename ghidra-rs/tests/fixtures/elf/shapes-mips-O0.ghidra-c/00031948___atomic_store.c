
void __atomic_store(u32 size,u8 *dest,u8 *src)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar2;
  u8 *puVar3;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  pcVar2 = &spinlocks.list[0].v + ((uint)dest & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar2;
    *pcVar2 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  if (size != 0) {
    puVar3 = dest + size;
    do {
      *dest = *src;
      dest = dest + 1;
      src = src + 1;
    } while (dest != puVar3);
  }
  SYNC(0);
  *pcVar2 = Unlocked;
  return;
}

