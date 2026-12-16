
/* WARNING: Type propagation algorithm not settling */

u128 * __atomic_fetch_umax_16(u128 *__return_storage_ptr__,u128 *ptr,u128 *val)

{
  bool bVar1;
  int iVar2;
  u128 *puVar3;
  uint uVar4;
  int iVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  uint in__r6;
  uint in__r7;
  uint in__r8;
  uint uVar9;
  uint uVar10;
  longlong lVar11;
  int *piVar12;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  lVar11 = ZEXT48(&spinlocks) + (ZEXT48(__return_storage_ptr__) & 0x1f8) * 8;
  do {
    do {
      piVar12 = (int *)lVar11;
      iVar2 = *piVar12;
      if (in_RESERVE != '\0') {
        iVar5 = storeWordConditionalIndexed(1,0,lVar11);
        *piVar12 = iVar5;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar2 == 0) << 1;
    sync(1);
  } while (iVar2 != 0);
  puVar3 = *(u128 **)__return_storage_ptr__;
  uVar4 = *(uint *)((int)__return_storage_ptr__ + 4);
  bVar7 = true;
  if (val < puVar3) {
    if (in__r6 < uVar4) goto LAB_000467b4;
LAB_00046860:
    uVar9 = *(uint *)((int)__return_storage_ptr__ + 8);
    bVar1 = false;
    if (puVar3 != val) goto LAB_0004686c;
LAB_000467bc:
    bVar7 = bVar1;
    uVar10 = (uint)*__return_storage_ptr__;
    bVar1 = uVar9 == in__r7;
    if (in__r7 < uVar9) goto LAB_000467cc;
LAB_00046880:
    bVar6 = false;
    if (uVar10 <= in__r8) goto LAB_0004688c;
LAB_000467d4:
    bVar8 = true;
    if (bVar1) goto LAB_000467d8;
LAB_00046894:
    if (uVar4 != in__r6 || puVar3 != val) goto joined_r0x000468b4;
  }
  else {
    bVar7 = false;
    if (uVar4 <= in__r6) goto LAB_00046860;
LAB_000467b4:
    uVar9 = *(uint *)((int)__return_storage_ptr__ + 8);
    bVar1 = true;
    if (puVar3 == val) goto LAB_000467bc;
LAB_0004686c:
    uVar10 = (uint)*__return_storage_ptr__;
    bVar1 = uVar9 == in__r7;
    if (uVar9 <= in__r7) goto LAB_00046880;
LAB_000467cc:
    bVar6 = true;
    if (in__r8 < uVar10) goto LAB_000467d4;
LAB_0004688c:
    bVar8 = false;
    if (!bVar1) goto LAB_00046894;
LAB_000467d8:
    bVar6 = bVar8;
    if (uVar4 != in__r6 || puVar3 != val) goto joined_r0x000468b4;
  }
  bVar7 = bVar6;
joined_r0x000468b4:
  if (bVar7) {
    in__r7 = uVar9;
    val = puVar3;
    in__r6 = uVar4;
    in__r8 = uVar10;
  }
  *(uint *)((int)__return_storage_ptr__ + 8) = in__r7;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = in__r8;
  *(u128 **)__return_storage_ptr__ = val;
  *(uint *)((int)__return_storage_ptr__ + 4) = in__r6;
  sync(1);
  *piVar12 = 0;
  return puVar3;
}

