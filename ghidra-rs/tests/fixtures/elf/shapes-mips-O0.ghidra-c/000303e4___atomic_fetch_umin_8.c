
u64 __atomic_fetch_umin_8(u64 *ptr,u64 val)

{
  bool bVar1;
  u64 uVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar3;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar4;
  uint uVar5;
  
  uVar5 = (uint)(val >> 0x20);
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u64 value@[???] */
  pcVar4 = &spinlocks.list[0].v + ((uint)ptr & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar3 = *pcVar4;
    *pcVar4 = Locked;
    SYNC(0);
  } while (cVar3 != Unlocked);
  uVar2 = *ptr;
  bVar1 = *(uint *)((int)ptr + 4) < uVar5;
  if (*(uint *)((int)ptr + 4) == uVar5) {
    bVar1 = (uint)*ptr < (uint)val;
  }
  if (bVar1) {
    val = *ptr;
  }
  *ptr = val;
  SYNC(0);
  *pcVar4 = Unlocked;
  return uVar2;
}

