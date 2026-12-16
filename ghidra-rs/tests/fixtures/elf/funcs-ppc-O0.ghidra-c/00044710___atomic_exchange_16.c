
u128 * __atomic_exchange_16(u128 *__return_storage_ptr__,u128 *ptr,u128 *val)

{
  int iVar1;
  u128 *puVar2;
  int iVar3;
  undefined4 in__r6;
  undefined4 in__r7;
  undefined4 in__r8;
  longlong lVar4;
  int *piVar5;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u128 value@[???] */
  lVar4 = ZEXT48(&spinlocks) + (ZEXT48(__return_storage_ptr__) & 0x1f8) * 8;
  do {
    do {
      piVar5 = (int *)lVar4;
      iVar1 = *piVar5;
      if (in_RESERVE != '\0') {
        iVar3 = storeWordConditionalIndexed(1,0,lVar4);
        *piVar5 = iVar3;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  puVar2 = *(u128 **)__return_storage_ptr__;
  *(u128 **)__return_storage_ptr__ = val;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = in__r6;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = in__r7;
  *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = in__r8;
  sync(1);
  *piVar5 = 0;
  return puVar2;
}

