
void __atomic_exchange(u32 size,u8 *ptr,u8 *val,u8 *old)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar2;
  u8 *puVar3;
  u8 *puVar4;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  pcVar2 = &spinlocks.list[0].v + ((uint)ptr & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar2;
    *pcVar2 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  if (size != 0) {
    puVar3 = old + size;
    puVar4 = ptr;
    do {
      *old = *puVar4;
      old = old + 1;
      puVar4 = puVar4 + 1;
    } while (old != puVar3);
  }
  if (size != 0) {
    puVar4 = ptr + size;
    do {
      *ptr = *val;
      ptr = ptr + 1;
      val = val + 1;
    } while (ptr != puVar4);
  }
  SYNC(0);
  *pcVar2 = Unlocked;
  return;
}

