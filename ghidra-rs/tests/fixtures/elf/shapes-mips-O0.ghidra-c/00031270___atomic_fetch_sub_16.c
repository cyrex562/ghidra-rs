
u128 * __atomic_fetch_sub_16(u128 *__return_storage_ptr__,u128 *ptr,u128 val)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  uint uVar2;
  u128 *puVar3;
  uint uVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar5;
  uint uVar6;
  uint uVar7;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  uVar7 = SUB164((undefined1  [16])val >> 0x40,0);
  pcVar5 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar5;
    *pcVar5 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  uVar4 = *(uint *)((int)__return_storage_ptr__ + 4);
  puVar3 = *(u128 **)__return_storage_ptr__;
  uVar6 = (uint)(uVar4 < val._4_4_);
  if (uVar4 == val._4_4_) {
    uVar6 = (uint)(puVar3 < (u128 *)val);
  }
  uVar2 = *(uint *)((int)__return_storage_ptr__ + 8);
  *(int *)__return_storage_ptr__ = (int)puVar3 - (int)(u128 *)val;
  *(uint *)((int)__return_storage_ptr__ + 4) = (uVar4 - val._4_4_) - (uint)(puVar3 < (u128 *)val);
  uVar4 = uVar2 - uVar7;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar4 - uVar6;
  *(uint *)((int)__return_storage_ptr__ + 0xc) =
       ((*(int *)((int)__return_storage_ptr__ + 0xc) - SUB164((undefined1  [16])val >> 0x60,0)) -
       (uint)(uVar2 < uVar7)) - (uint)(uVar4 < uVar6);
  SYNC(0);
  *pcVar5 = Unlocked;
  return puVar3;
}

