
u64 __atomic_fetch_nand_8(u64 *ptr,u64 val)

{
  int iVar1;
  int iVar2;
  u64 uVar3;
  u64 uVar4;
  uint in__r5;
  uint in__r6;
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
        iVar2 = storeWordConditionalIndexed(1,0,lVar5);
        *piVar6 = iVar2;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  uVar4 = *ptr;
  uVar3 = *ptr;
  *(uint *)ptr = ~(*(uint *)ptr & in__r5);
  *(uint *)((int)ptr + 4) = ~((uint)uVar4 & in__r6);
  sync(1);
  *piVar6 = 0;
  return uVar3;
}

