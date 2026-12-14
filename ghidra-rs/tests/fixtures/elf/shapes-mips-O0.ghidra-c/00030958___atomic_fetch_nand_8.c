
u64 __atomic_fetch_nand_8(u64 *ptr,u64 val)

{
  u64 uVar1;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar3;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u64 value@[???] */
  pcVar3 = &spinlocks.list[0].v + ((uint)ptr & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar2 = *pcVar3;
    *pcVar3 = Locked;
    SYNC(0);
  } while (cVar2 != Unlocked);
  uVar1 = *ptr;
  *(uint *)ptr = ~((uint)*ptr & (uint)val);
  *(uint *)((int)ptr + 4) = ~(*(uint *)((int)ptr + 4) & (uint)(val >> 0x20));
  SYNC(0);
  *pcVar3 = Unlocked;
  return uVar1;
}

