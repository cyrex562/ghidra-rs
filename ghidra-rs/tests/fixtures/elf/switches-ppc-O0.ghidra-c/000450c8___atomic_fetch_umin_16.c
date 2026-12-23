
/* WARNING: Type propagation algorithm not settling */

u128 * __atomic_fetch_umin_16(u128 *__return_storage_ptr__,u128 *ptr,u128 *val)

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
  if (puVar3 < val) {
    if (uVar4 < in__r6) goto LAB_00045138;
LAB_000451e4:
    uVar9 = *(uint *)((int)__return_storage_ptr__ + 8);
    bVar1 = false;
    if (puVar3 != val) goto LAB_000451f0;
LAB_00045140:
    bVar7 = bVar1;
    uVar10 = (uint)*__return_storage_ptr__;
    bVar1 = uVar9 == in__r7;
    if (uVar9 < in__r7) goto LAB_00045150;
LAB_00045204:
    bVar6 = false;
    if (in__r8 <= uVar10) goto LAB_00045210;
LAB_00045158:
    bVar8 = true;
    if (bVar1) goto LAB_0004515c;
LAB_00045218:
    if (uVar4 != in__r6 || puVar3 != val) goto joined_r0x00045238;
  }
  else {
    bVar7 = false;
    if (in__r6 <= uVar4) goto LAB_000451e4;
LAB_00045138:
    uVar9 = *(uint *)((int)__return_storage_ptr__ + 8);
    bVar1 = true;
    if (puVar3 == val) goto LAB_00045140;
LAB_000451f0:
    uVar10 = (uint)*__return_storage_ptr__;
    bVar1 = uVar9 == in__r7;
    if (in__r7 <= uVar9) goto LAB_00045204;
LAB_00045150:
    bVar6 = true;
    if (uVar10 < in__r8) goto LAB_00045158;
LAB_00045210:
    bVar8 = false;
    if (!bVar1) goto LAB_00045218;
LAB_0004515c:
    bVar6 = bVar8;
    if (uVar4 != in__r6 || puVar3 != val) goto joined_r0x00045238;
  }
  bVar7 = bVar6;
joined_r0x00045238:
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

