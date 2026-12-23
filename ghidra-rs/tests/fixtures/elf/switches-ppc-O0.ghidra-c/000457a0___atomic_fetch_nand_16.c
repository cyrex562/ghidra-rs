
u128 * __atomic_fetch_nand_16(u128 *__return_storage_ptr__,u128 *ptr,u128 *val)

{
  int iVar1;
  u128 *puVar2;
  int iVar3;
  u128 uVar4;
  uint in__r6;
  uint in__r7;
  uint in__r8;
  longlong lVar5;
  int *piVar6;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  lVar5 = ZEXT48(&spinlocks) + (ZEXT48(__return_storage_ptr__) & 0x1f8) * 8;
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
  puVar2 = *(u128 **)__return_storage_ptr__;
  uVar4 = *__return_storage_ptr__;
  *(uint *)__return_storage_ptr__ = ~((uint)puVar2 & (uint)val);
  *(uint *)((int)__return_storage_ptr__ + 4) =
       ~(*(uint *)((int)__return_storage_ptr__ + 4) & in__r6);
  *(uint *)((int)__return_storage_ptr__ + 8) =
       ~(*(uint *)((int)__return_storage_ptr__ + 8) & in__r7);
  *(uint *)((int)__return_storage_ptr__ + 0xc) = ~((uint)uVar4 & in__r8);
  sync(1);
  *piVar6 = 0;
  return puVar2;
}

