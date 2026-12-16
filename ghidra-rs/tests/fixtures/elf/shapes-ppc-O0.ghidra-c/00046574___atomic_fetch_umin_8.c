
/* WARNING: Type propagation algorithm not settling */

u64 __atomic_fetch_umin_8(u64 *ptr,u64 val)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  u64 uVar5;
  bool bVar6;
  bool bVar7;
  uint in__r5;
  uint in__r6;
  uint uVar8;
  longlong lVar9;
  int *piVar10;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: compiler_rt.atomics.SpinlockTable.Spinlock * sl@[???]
                       Unresolved local var: u64 value@[???] */
  lVar9 = ZEXT48(&spinlocks) + (ZEXT48(ptr) & 0x1f8) * 8;
  do {
    do {
      piVar10 = (int *)lVar9;
      iVar3 = *piVar10;
      if (in_RESERVE != '\0') {
        iVar4 = storeWordConditionalIndexed(1,0,lVar9);
        *piVar10 = iVar4;
        in_cr0 = 2;
      }
    } while (!(bool)(in_cr0 >> 1 & 1));
    in_cr0 = (iVar3 == 0) << 1;
    sync(1);
  } while (iVar3 != 0);
  uVar8 = *(uint *)ptr;
  uVar5 = *ptr;
  bVar1 = uVar8 < in__r5;
  bVar2 = uVar8 != in__r5;
  bVar7 = (uint)*ptr < in__r6;
  if (!bVar2) {
    bVar1 = bVar7;
  }
  bVar6 = bVar2 || !bVar7;
  if (bVar1) {
    in__r6 = (uint)*ptr;
    bVar6 = !bVar2 && !bVar7;
  }
  if (bVar6) {
    uVar8 = in__r5;
  }
  *(uint *)ptr = uVar8;
  *(uint *)((int)ptr + 4) = in__r6;
  sync(1);
  *piVar10 = 0;
  return uVar5;
}

