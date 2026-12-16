
u128 * __atomic_fetch_sub_16(u128 *__return_storage_ptr__,u128 *ptr,u128 *val)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  u128 *puVar5;
  int iVar6;
  ulonglong in_r6;
  ulonglong in_r7;
  ulonglong in_r8;
  ulonglong uVar7;
  longlong lVar8;
  int *piVar9;
  bool bVar10;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  lVar8 = ZEXT48(&spinlocks) + (ZEXT48(__return_storage_ptr__) & 0x1f8) * 8;
  do {
    do {
      piVar9 = (int *)lVar8;
      iVar2 = *piVar9;
      if (in_RESERVE != '\0') {
        iVar6 = storeWordConditionalIndexed(1,0,lVar8);
        *piVar9 = iVar6;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar2 == 0) << 1;
    sync(1);
  } while (iVar2 != 0);
  uVar3 = *(uint *)((int)__return_storage_ptr__ + 8);
  uVar7 = (ulonglong)uVar3;
  uVar4 = *(uint *)((int)__return_storage_ptr__ + 4);
  bVar10 = (uint)*__return_storage_ptr__ < in_r8;
  puVar5 = *(u128 **)__return_storage_ptr__;
  bVar1 = uVar7 - in_r7 < (ulonglong)bVar10;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = (uint)*__return_storage_ptr__ - (int)in_r8;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar3 - ((int)in_r7 + (uint)bVar10);
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar4 - ((int)in_r6 + (uint)(uVar7 < in_r7 || bVar1))
  ;
  *(uint *)__return_storage_ptr__ =
       (int)puVar5 -
       ((int)val + (uint)(uVar4 < in_r6 || uVar4 - in_r6 < (ulonglong)(uVar7 < in_r7 || bVar1)));
  sync(1);
  *piVar9 = 0;
  return puVar5;
}

