
/* WARNING: Removing unreachable block (ram,0x00034a30) */

i32 * wcpncpy(usize max,i32 *dst,i32 *src)

{
  bool bVar1;
  undefined1 *puVar2;
  undefined4 in_register_00000028;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  int *piVar7;
  longlong lVar6;
  ulonglong uVar8;
  longlong lVar9;
  
  uVar3 = CONCAT44(in_register_00000028,src);
                    /* Unresolved local var: usize src_len@[???]
                       Unresolved local var: u32 copying_len@[???] */
  if (src == (i32 *)0x0) {
    uVar5 = 0;
    bVar1 = false;
  }
  else {
                    /* Unresolved local var: usize i@[???] */
    piVar7 = dst + -1;
    uVar5 = 0;
    uVar8 = uVar3;
    do {
      piVar7 = piVar7 + 1;
      if (*piVar7 == 0) goto LAB_000349b4;
      uVar5 = uVar5 + 1;
      uVar8 = uVar8 - 1;
    } while (uVar8 != 0);
    uVar5 = uVar3;
LAB_000349b4:
    bVar1 = (uVar5 & 0xffffffff) < ZEXT48(src);
    if (ZEXT48(src) < (uVar5 & 0xffffffff)) goto LAB_000349c4;
  }
  uVar3 = uVar5;
LAB_000349c4:
  uVar3 = uVar3 & 0x3fffffff;
  if (uVar3 != 0) {
    puVar2 = (undefined1 *)((int)dst + -1);
    lVar6 = (ulonglong)max - 1;
    lVar9 = uVar3 * 4;
    do {
      puVar2 = puVar2 + 1;
      lVar6 = lVar6 + 1;
      *(undefined1 *)lVar6 = *puVar2;
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
  }
  lVar6 = (ulonglong)max + uVar3 * 4;
  if (bVar1) {
    lVar4 = ((((ZEXT48(src) & 0x3fffffff) * 4 + uVar3 * -4) - 4 & 0xffffffff) >> 2) + 1;
    lVar9 = lVar6 + -4;
    do {
      lVar9 = lVar9 + 4;
      *(undefined4 *)lVar9 = 0;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
  }
  return (i32 *)lVar6;
}

