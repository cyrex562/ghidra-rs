
u128 * __atomic_fetch_umin_16(u128 *__return_storage_ptr__,u128 *ptr,u128 val)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar3;
  uint uVar4;
  u128 *puVar5;
  uint uVar6;
  uint uVar7;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar8;
  uint uVar9;
  uint uVar10;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  uVar10 = SUB164((undefined1  [16])val >> 0x60,0);
  uVar9 = SUB164((undefined1  [16])val >> 0x40,0);
  pcVar8 = &spinlocks.list[0].v + ((uint)__return_storage_ptr__ & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar3 = *pcVar8;
    *pcVar8 = Locked;
    SYNC(0);
  } while (cVar3 != Unlocked);
  uVar6 = *(uint *)((int)__return_storage_ptr__ + 4);
  puVar5 = *(u128 **)__return_storage_ptr__;
  uVar4 = *(uint *)((int)__return_storage_ptr__ + 8);
  bVar2 = uVar6 < val._4_4_;
  if (uVar6 == val._4_4_) {
    bVar2 = puVar5 < (u128 *)val;
  }
  uVar7 = *(uint *)((int)__return_storage_ptr__ + 0xc);
  bVar1 = uVar7 < uVar10;
  if ((uVar7 ^ uVar10) == 0) {
    bVar1 = uVar4 < uVar9;
  }
  if (uVar4 == uVar9 && (uVar7 ^ uVar10) == 0) {
    bVar1 = bVar2;
  }
  if (bVar1) {
    val._4_4_ = uVar6;
    val._0_4_ = puVar5;
    uVar10 = uVar7;
    uVar9 = uVar4;
  }
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar9;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = uVar10;
  *(u128 **)__return_storage_ptr__ = (u128 *)val;
  *(uint *)((int)__return_storage_ptr__ + 4) = val._4_4_;
  SYNC(0);
  *pcVar8 = Unlocked;
  return puVar5;
}

