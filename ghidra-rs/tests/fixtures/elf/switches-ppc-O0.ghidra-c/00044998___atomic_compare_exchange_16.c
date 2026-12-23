
i32 __atomic_compare_exchange_16(u128 *ptr,u128 *expected,u128 *desired)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  undefined4 in__r6;
  undefined4 in__r7;
  undefined4 in__r8;
  longlong lVar9;
  int *piVar10;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  lVar9 = ZEXT48(&spinlocks) + (ZEXT48(ptr) & 0x1f8) * 8;
  do {
    do {
      piVar10 = (int *)lVar9;
      iVar1 = *piVar10;
      if (in_RESERVE != '\0') {
        iVar5 = storeWordConditionalIndexed(1,0,lVar9);
        *piVar10 = iVar5;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  iVar1 = (int)*ptr;
  iVar5 = *(int *)((int)ptr + 4);
  iVar2 = *(int *)((int)ptr + 8);
  iVar3 = *(int *)ptr;
  iVar4 = *(int *)expected;
  bVar7 = iVar1 != (int)*expected;
  bVar8 = iVar5 != *(int *)((int)expected + 4);
  bVar6 = iVar2 != *(int *)((int)expected + 8);
  if ((bVar7 || bVar8) || (bVar6 || iVar3 != iVar4)) {
    *(int *)expected = iVar3;
    *(int *)((int)expected + 4) = iVar5;
    *(int *)((int)expected + 8) = iVar2;
    *(int *)((int)expected + 0xc) = iVar1;
  }
  else {
    *(u128 **)ptr = desired;
    *(undefined4 *)((int)ptr + 4) = in__r6;
    *(undefined4 *)((int)ptr + 8) = in__r7;
    *(undefined4 *)((int)ptr + 0xc) = in__r8;
  }
  sync(1);
  *piVar10 = 0;
  return (i32)((!bVar7 && !bVar8) && (!bVar6 && iVar3 == iVar4));
}

