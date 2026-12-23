
u128 * __atomic_load_16(u128 *__return_storage_ptr__,u128 *src)

{
  int iVar1;
  u128 *puVar2;
  int iVar3;
  longlong lVar4;
  int *piVar5;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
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
  sync(1);
  *piVar5 = 0;
  return puVar2;
}

