
i32 __atomic_compare_exchange_16(u128 *ptr,u128 *expected,u128 desired)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock cVar5;
  compiler_rt_atomics_SpinlockTable_Spinlock_other_lock *pcVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  pcVar6 = &spinlocks.list[0].v + ((uint)ptr & 0x1f8) * 2;
  do {
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock.other_lock
                       flag@[???] */
    cVar5 = *pcVar6;
    *pcVar6 = Locked;
    SYNC(0);
  } while (cVar5 != Unlocked);
  iVar7 = *(int *)((int)ptr + 0xc);
  iVar8 = *(int *)((int)ptr + 4);
  iVar9 = *(int *)((int)ptr + 8);
  iVar10 = (int)*ptr;
  bVar3 = iVar10 != (int)*expected;
  bVar4 = iVar9 != *(int *)((int)expected + 8);
  bVar1 = iVar8 != *(int *)((int)expected + 4);
  bVar2 = iVar7 != *(int *)((int)expected + 0xc);
  if ((bVar3 || bVar4) || (bVar1 || bVar2)) {
    *(int *)expected = iVar10;
    *(int *)((int)expected + 4) = iVar8;
    *(int *)((int)expected + 8) = iVar9;
    *(int *)((int)expected + 0xc) = iVar7;
  }
  else {
    *(int *)((int)ptr + 0xc) = SUB164((undefined1  [16])desired >> 0x60,0);
    *(undefined4 *)ptr = (undefined4)desired;
    *(undefined4 *)((int)ptr + 4) = desired._4_4_;
    *(int *)((int)ptr + 8) = SUB164((undefined1  [16])desired >> 0x40,0);
  }
  SYNC(0);
  *pcVar6 = Unlocked;
  return (uint)((!bVar3 && !bVar4) && (!bVar1 && !bVar2));
}

