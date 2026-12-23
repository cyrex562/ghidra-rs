
void __atomic_store(u32 size,u8 *dest,u8 *src)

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
  lVar5 = ZEXT48(&spinlocks) + (ZEXT48(dest) & 0x1f8) * 8;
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
    puVar4 = src + -1;
    puVar3 = dest + -1;
    do {
      puVar4 = puVar4 + 1;
      puVar3 = puVar3 + 1;
      *puVar3 = *puVar4;
      lVar7 = lVar7 + -1;
    } while (lVar7 != 0);
  }
  sync(1);
  *piVar6 = 0;
  return;
}

