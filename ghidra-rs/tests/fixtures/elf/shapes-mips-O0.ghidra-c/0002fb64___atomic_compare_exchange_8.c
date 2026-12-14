
i32 __atomic_compare_exchange_8(u64 *ptr,u64 *expected,u64 desired)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar3;
  int iVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar5;
  int iVar6;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u64 value@[???] */
  pcVar5 = &spinlocks.list[0].v + ((uint)ptr & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar3 = *pcVar5;
    *pcVar5 = Locked;
    SYNC(0);
  } while (cVar3 != Unlocked);
  iVar4 = *(int *)((int)ptr + 4);
  iVar6 = (int)*ptr;
  bVar1 = iVar6 != (int)*expected;
  bVar2 = iVar4 != *(int *)((int)expected + 4);
  if (bVar1 || bVar2) {
    *(int *)((int)expected + 4) = iVar4;
    *(int *)expected = iVar6;
  }
  else {
    *ptr = desired;
  }
  SYNC(0);
  *pcVar5 = Unlocked;
  return (uint)(!bVar1 && !bVar2);
}

