
u128 * __atomic_fetch_add_16(u128 *__return_storage_ptr__,u128 *ptr,u128 *val)

{
  ulonglong uVar1;
  int iVar2;
  uint uVar3;
  u128 *puVar4;
  int iVar5;
  ulonglong in_r6;
  ulonglong in_r7;
  ulonglong in_r8;
  longlong lVar6;
  int *piVar7;
  bool bVar8;
  bool bVar9;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  lVar6 = ZEXT48(&spinlocks) + (ZEXT48(__return_storage_ptr__) & 0x1f8) * 8;
  do {
    do {
      piVar7 = (int *)lVar6;
      iVar2 = *piVar7;
      if (in_RESERVE != '\0') {
        iVar5 = storeWordConditionalIndexed(1,0,lVar6);
        *piVar7 = iVar5;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar2 == 0) << 1;
    sync(1);
  } while (iVar2 != 0);
  uVar3 = *(uint *)((int)__return_storage_ptr__ + 4);
  bVar8 = CARRY8((ulonglong)(uint)*__return_storage_ptr__,in_r8);
  puVar4 = *(u128 **)__return_storage_ptr__;
  uVar1 = (ulonglong)bVar8;
  bVar9 = CARRY8(in_r7,uVar1) ||
          CARRY8((ulonglong)*(uint *)((int)__return_storage_ptr__ + 8),in_r7 + uVar1);
  uVar1 = (ulonglong)bVar9;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = (uint)*__return_storage_ptr__ + (int)in_r8;
  *(uint *)((int)__return_storage_ptr__ + 8) =
       *(uint *)((int)__return_storage_ptr__ + 8) + (int)in_r7 + (uint)bVar8;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar3 + (int)in_r6 + (uint)bVar9;
  *(uint *)__return_storage_ptr__ =
       (int)puVar4 + (int)val +
       (uint)(CARRY8(in_r6,uVar1) || CARRY8((ulonglong)uVar3,in_r6 + uVar1));
  sync(1);
  *piVar7 = 0;
  return puVar4;
}

