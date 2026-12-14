
u128 * __atomic_fetch_add_16(u128 *__return_storage_ptr__,u128 *ptr,u128 val)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  u128 *puVar2;
  uint uVar3;
  uint uVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar5;
  uint uVar6;
  uint uVar7;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  pcVar5 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar5;
    *pcVar5 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  puVar2 = *(u128 **)__return_storage_ptr__;
  uVar3 = *(uint *)((int)__return_storage_ptr__ + 4);
  uVar4 = (uint)((u128 *)((int)puVar2 + (int)val) < puVar2);
  *(u128 **)__return_storage_ptr__ = (u128 *)((int)puVar2 + (int)val);
  uVar6 = uVar3 + val._4_4_ + uVar4;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar6;
  uVar7 = (uint)(uVar6 < uVar3);
  if (uVar6 == uVar3) {
    uVar7 = uVar4;
  }
  uVar3 = *(uint *)((int)__return_storage_ptr__ + 8);
  uVar4 = uVar3 + SUB164((undefined1  [16])val >> 0x40,0);
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar4 + uVar7;
  *(uint *)((int)__return_storage_ptr__ + 0xc) =
       *(int *)((int)__return_storage_ptr__ + 0xc) + SUB164((undefined1  [16])val >> 0x60,0) +
       (uint)(uVar4 < uVar3) + (uint)(uVar4 + uVar7 < uVar4);
  SYNC(0);
  *pcVar5 = Unlocked;
  return puVar2;
}

