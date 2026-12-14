
u128 * __atomic_fetch_nand_16(u128 *__return_storage_ptr__,u128 *ptr,u128 val)

{
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar1;
  u128 *puVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar3;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  pcVar3 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar1 = *pcVar3;
    *pcVar3 = Locked;
    SYNC(0);
  } while (cVar1 != Unlocked);
  puVar2 = *(u128 **)__return_storage_ptr__;
  *(uint *)((int)__return_storage_ptr__ + 8) =
       ~(*(uint *)((int)__return_storage_ptr__ + 8) & SUB164((undefined1  [16])val >> 0x40,0));
  *(uint *)((int)__return_storage_ptr__ + 4) =
       ~(*(uint *)((int)__return_storage_ptr__ + 4) & val._4_4_);
  *(uint *)__return_storage_ptr__ = ~((uint)puVar2 & (uint)val);
  *(uint *)((int)__return_storage_ptr__ + 0xc) =
       ~(*(uint *)((int)__return_storage_ptr__ + 0xc) & SUB164((undefined1  [16])val >> 0x60,0));
  SYNC(0);
  *pcVar3 = Unlocked;
  return puVar2;
}

