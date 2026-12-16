
i32 __atomic_compare_exchange_8(u64 *ptr,u64 *expected,u64 desired)

{
  int iVar1;
  int iVar2;
  int iVar3;
  bool bVar4;
  undefined4 in__r5;
  undefined4 in__r6;
  longlong lVar5;
  int *piVar6;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u64 value@[???] */
  lVar5 = ZEXT48(&spinlocks) + (ZEXT48(ptr) & 0x1f8) * 8;
  do {
    do {
      piVar6 = (int *)lVar5;
      iVar1 = *piVar6;
      if (in_RESERVE != '\0') {
        iVar3 = storeWordConditionalIndexed(1,0,lVar5);
        *piVar6 = iVar3;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  iVar1 = (int)*ptr;
  iVar3 = *(int *)ptr;
  iVar2 = *(int *)expected;
  bVar4 = iVar1 != (int)*expected;
  if (bVar4 || iVar3 != iVar2) {
    *(int *)expected = iVar3;
    *(int *)((int)expected + 4) = iVar1;
  }
  else {
    *(undefined4 *)ptr = in__r5;
    *(undefined4 *)((int)ptr + 4) = in__r6;
  }
  sync(1);
  *piVar6 = 0;
  return (i32)(!bVar4 && iVar3 == iVar2);
}

