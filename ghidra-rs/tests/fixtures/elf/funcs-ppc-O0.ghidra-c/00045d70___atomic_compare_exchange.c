
i32 __atomic_compare_exchange(u32 size,u8 *ptr,u8 *expected,u8 *desired)

{
  int iVar1;
  int iVar2;
  undefined4 in_register_00000018;
  i32 iVar3;
  u8 *puVar4;
  longlong lVar5;
  int *piVar6;
  u8 *puVar7;
  char in_RESERVE;
  byte in_cr0;
  longlong lVar8;
  
  lVar8 = CONCAT44(in_register_00000018,size);
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  lVar5 = ZEXT48(&spinlocks) + (ZEXT48(ptr) & 0x1f8) * 8;
  do {
    do {
      piVar6 = (int *)lVar5;
      iVar1 = *piVar6;
      if (in_RESERVE != '\0') {
        iVar2 = storeWordConditionalIndexed(1,0,lVar5);
        *piVar6 = iVar2;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  if (size != 0) {
    puVar7 = ptr + -1;
                    /* Unresolved local var: u8 b@[???] */
    puVar4 = expected + -1;
    lVar5 = lVar8;
    do {
      puVar4 = puVar4 + 1;
      puVar7 = puVar7 + 1;
      if (*puVar4 != *puVar7) {
        puVar4 = ptr + -1;
        puVar7 = expected + -1;
        do {
          puVar4 = puVar4 + 1;
          puVar7 = puVar7 + 1;
          *puVar7 = *puVar4;
          lVar8 = lVar8 + -1;
        } while (lVar8 != 0);
        iVar3 = 0;
        goto LAB_00045e10;
      }
      lVar5 = lVar5 + -1;
    } while (lVar5 != 0);
  }
  iVar3 = 1;
  if (size != 0) {
    puVar4 = desired + -1;
    puVar7 = ptr + -1;
    do {
      puVar4 = puVar4 + 1;
      puVar7 = puVar7 + 1;
      *puVar7 = *puVar4;
      lVar8 = lVar8 + -1;
    } while (lVar8 != 0);
  }
LAB_00045e10:
  sync(1);
  *piVar6 = 0;
  return iVar3;
}

