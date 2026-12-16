
/* WARNING: Removing unreachable block (ram,0x00034920) */

i32 * wcsncpy(i32 *dst,i32 *src,usize max)

{
  bool bVar1;
  undefined1 *puVar2;
  undefined4 in_register_00000028;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  int *piVar6;
  undefined1 *puVar7;
  ulonglong uVar8;
  longlong lVar9;
  
  uVar3 = CONCAT44(in_register_00000028,max);
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u32 copying_len@[???] */
  if (max == 0) {
    uVar5 = 0;
    bVar1 = false;
  }
  else {
                    /* Unresolved local var: usize i@[???] */
    piVar6 = src + -1;
    uVar5 = 0;
    uVar8 = uVar3;
    do {
      piVar6 = piVar6 + 1;
      if (*piVar6 == 0) goto LAB_000348a4;
      uVar5 = uVar5 + 1;
      uVar8 = uVar8 - 1;
    } while (uVar8 != 0);
    uVar5 = uVar3;
LAB_000348a4:
    bVar1 = (uVar5 & 0xffffffff) < (ulonglong)max;
    if ((ulonglong)max < (uVar5 & 0xffffffff)) goto LAB_000348b4;
  }
  uVar3 = uVar5;
LAB_000348b4:
  uVar3 = uVar3 & 0x3fffffff;
  if (uVar3 != 0) {
    puVar2 = (undefined1 *)((int)src + -1);
    puVar7 = (undefined1 *)((int)dst + -1);
    lVar9 = uVar3 * 4;
    do {
      puVar2 = puVar2 + 1;
      puVar7 = puVar7 + 1;
      *puVar7 = *puVar2;
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
  }
  if (bVar1) {
    lVar4 = (((((ulonglong)max & 0x3fffffff) * 4 + uVar3 * -4) - 4 & 0xffffffff) >> 2) + 1;
    lVar9 = uVar3 * 4 + ZEXT48(dst) + -4;
    do {
      lVar9 = lVar9 + 4;
      *(undefined4 *)lVar9 = 0;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
  }
  return dst;
}

