
i32 __atomic_compare_exchange(u32 size,u8 *ptr,u8 *expected,u8 *desired)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  u8 *puVar2;
  i32 iVar3;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar4;
  u8 *puVar5;
  u32 uVar6;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  pcVar4 = &spinlocks.list[0].v + ((uint)ptr & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar4;
    *pcVar4 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  if (size != 0) {
    puVar2 = ptr;
    puVar5 = expected;
    uVar6 = size;
    do {
                    /* Unresolved local var: u8 b@[???]
                       Unresolved local var: usize i@[???] */
      if (*puVar5 != *puVar2) {
        iVar3 = 0;
        if (size != 0) {
          puVar2 = expected + size;
          do {
            *expected = *ptr;
            expected = expected + 1;
            ptr = ptr + 1;
          } while (expected != puVar2);
        }
        goto LAB_00031878;
      }
      puVar2 = puVar2 + 1;
      uVar6 = uVar6 - 1;
      puVar5 = puVar5 + 1;
    } while (uVar6 != 0);
  }
  iVar3 = 1;
  if (size != 0) {
    puVar2 = ptr + size;
    do {
      *ptr = *desired;
      ptr = ptr + 1;
      desired = desired + 1;
    } while (ptr != puVar2);
  }
LAB_00031878:
  SYNC(0);
  *pcVar4 = Unlocked;
  return iVar3;
}

