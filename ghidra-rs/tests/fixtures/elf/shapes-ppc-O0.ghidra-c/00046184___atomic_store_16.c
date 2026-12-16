
void __atomic_store_16(u128 *dst,u128 *value)

{
  int iVar1;
  int iVar2;
  longlong lVar3;
  int *piVar4;
  undefined4 in__r5;
  undefined4 in__r6;
  undefined4 in__r7;
  undefined4 in__r8;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                        */
  lVar3 = ZEXT48(&spinlocks) + (ZEXT48(dst) & 0x1f8) * 8;
  do {
    do {
      piVar4 = (int *)lVar3;
      iVar1 = *piVar4;
      if (in_RESERVE != '\0') {
        iVar2 = storeWordConditionalIndexed(1,0,lVar3);
        *piVar4 = iVar2;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar1 == 0) << 1;
    sync(1);
  } while (iVar1 != 0);
  *(undefined4 *)dst = in__r5;
  *(undefined4 *)((int)dst + 4) = in__r6;
  *(undefined4 *)((int)dst + 8) = in__r7;
  *(undefined4 *)((int)dst + 0xc) = in__r8;
  sync(1);
  *piVar4 = 0;
  return;
}

