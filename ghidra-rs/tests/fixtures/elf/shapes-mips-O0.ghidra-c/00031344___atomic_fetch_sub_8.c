
u64 __atomic_fetch_sub_8(u64 *ptr,u64 val)

{
  u64 uVar1;
  u64 uVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar3;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar4;
  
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
  uVar1 = *ptr;
  *(uint *)ptr = (uint)uVar2 - (uint)val;
  *(uint *)((int)ptr + 4) =
       (*(int *)((int)ptr + 4) - (int)(val >> 0x20)) - (uint)((uint)uVar2 < (uint)val);
  SYNC(0);
  *pcVar4 = Unlocked;
  return uVar1;
}

