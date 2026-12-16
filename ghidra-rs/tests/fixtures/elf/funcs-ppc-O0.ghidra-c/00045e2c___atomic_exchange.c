
void __atomic_exchange(u32 size,u8 *ptr,u8 *val,u8 *old)

{
  int iVar1;
  int iVar2;
  undefined4 in_register_00000018;
  u8 *puVar3;
  u8 *puVar4;
  longlong lVar5;
  int *piVar6;
  char in_RESERVE;
  byte in_cr0;
  longlong lVar7;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  lVar7 = CONCAT44(in_register_00000018,size);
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
    puVar3 = ptr + -1;
    puVar4 = old + -1;
    lVar5 = lVar7;
    do {
      puVar3 = puVar3 + 1;
      puVar4 = puVar4 + 1;
      *puVar4 = *puVar3;
      lVar5 = lVar5 + -1;
    } while (lVar5 != 0);
  }
  if (size != 0) {
    puVar4 = ptr + -1;
    puVar3 = val + -1;
    do {
      puVar3 = puVar3 + 1;
      puVar4 = puVar4 + 1;
      *puVar4 = *puVar3;
      lVar7 = lVar7 + -1;
    } while (lVar7 != 0);
  }
  sync(1);
  *piVar6 = 0;
  return;
}

