
/* WARNING: Removing unreachable block (ram,0x004780f4) */
/* WARNING: Removing unreachable block (ram,0x00478364) */
/* WARNING: Removing unreachable block (ram,0x00478008) */
/* WARNING: Removing unreachable block (ram,0x004781bc) */
/* WARNING: Removing unreachable block (ram,0x00478164) */
/* WARNING: Removing unreachable block (ram,0x00478038) */

uint * __floateidf(uint *param_1,ulonglong param_2)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  uint3 uVar5;
  uint5 uVar6;
  uint6 uVar7;
  uint7 uVar8;
  longlong lVar9;
  char cVar11;
  ulonglong uVar10;
  ulonglong uVar12;
  longlong lVar13;
  uint *puVar14;
  ulonglong uVar15;
  sbyte sVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  
  if (param_2 == 0) {
    uVar15 = 1;
  }
  else {
    cVar11 = '\x10';
    if ((int)((param_2 + 7 & 0x1fff8) >> 3) != 1) {
      cVar11 = '\0';
      __clzdi2();
    }
    uVar17 = 1L << (0x10U - cVar11 & 0x1f) & 0xffffffff0001ffff;
    uVar15 = 0x10;
    if ((uint)uVar17 < 0x10) {
      uVar15 = uVar17;
    }
  }
  uVar17 = (((param_2 & 0xfff8) >> 3) + (ulonglong)((param_2 & 7) != 0) + uVar15) - 1 & -uVar15;
  uVar15 = uVar17 & 0xffff;
  uVar18 = uVar15 >> 2;
  if (uVar18 < 2) {
    if (uVar18 == 0) {
      fzerod();
      return param_1;
    }
    if (uVar18 == 1) {
      return (uint *)(ulonglong)*param_1;
    }
  }
  else {
    if (uVar18 == 2) {
      return *(uint **)param_1;
    }
    if (uVar18 == 3) {
      uVar2 = param_1[1];
      __floattidf((longlong)(int)*param_1,*(undefined8 *)(param_1 + 1));
      return (uint *)((ulonglong)uVar2 << 0x20);
    }
    if (uVar18 == 4) {
      uVar2 = param_1[3];
      __floattidf(*(undefined8 *)param_1,*(undefined8 *)(param_1 + 2));
      return (uint *)(ulonglong)uVar2;
    }
  }
  if ((uVar17 & 0xffff) == 0) {
    lVar13 = 0;
  }
  else {
    uVar2 = *param_1;
    lVar13 = 0;
    lVar9 = uVar18 - 1;
    puVar14 = param_1;
    do {
      uVar3 = *puVar14;
      uVar10 = 0x20;
      if (uVar3 != (int)uVar2 >> 0x1f) {
        uVar10 = 0;
        __clzdi2();
      }
      lVar13 = lVar13 + (uVar10 & 0xffffffff);
      if (uVar3 != (int)uVar2 >> 0x1f) break;
      puVar14 = puVar14 + 1;
      bVar4 = lVar9 != 0;
      lVar9 = lVar9 + -1;
    } while (bVar4);
  }
  uVar10 = (uVar15 << 3 | 1) - lVar13;
  uVar12 = uVar10 - 0x38;
  if (uVar10 < uVar12) {
    uVar12 = 0;
  }
  uVar10 = uVar12 >> 5;
  if (uVar10 != 0) {
    lVar13 = uVar10 << 2;
    puVar14 = param_1 + uVar18;
    uVar19 = 1;
    do {
      puVar14 = puVar14 + -1;
      if (*puVar14 != 0) goto LAB_00478270;
      lVar13 = lVar13 + -4;
    } while (lVar13 != 0);
  }
  uVar19 = 0;
  if ((param_1[(uVar18 - 1) - uVar10] & ~(uint)(-1L << ((byte)uVar12 & 0x1f))) != 0) {
    uVar19 = 1;
  }
LAB_00478270:
  if ((uVar17 & 0xffff) == 0) {
    param_1 = (uint *)0x1;
  }
  lVar13 = uVar15 - (uVar12 >> 3);
  bVar1 = *(byte *)((longlong)param_1 + lVar13 + -7);
  uVar5 = CONCAT12(*(undefined1 *)((longlong)param_1 + lVar13 + -5),
                   CONCAT11(*(undefined1 *)((longlong)param_1 + lVar13 + -6),bVar1));
  uVar6 = CONCAT14(*(undefined1 *)((longlong)param_1 + lVar13 + -3),
                   CONCAT13(*(undefined1 *)((longlong)param_1 + lVar13 + -4),uVar5));
  uVar7 = CONCAT15(*(undefined1 *)((longlong)param_1 + lVar13 + -2),uVar6);
  uVar8 = CONCAT16(*(undefined1 *)((longlong)param_1 + lVar13 + -1),uVar7);
  sVar16 = (sbyte)(uVar12 & 7);
  uVar15 = (((ulonglong)bVar1 << 0x38 | ((ulonglong)uVar5 & 0xff00) << 0x28 |
             ((ulonglong)uVar6 & 0xff0000) << 0x18 | ((ulonglong)uVar8 & 0xff000000) << 8 |
            (ulonglong)(uVar8 >> 0x28) & 0xff00 |
            (ulonglong)(uVar6 >> 8) & 0xff000000 | (ulonglong)(uVar7 >> 0x18) & 0xff0000) >> 8) >>
           sVar16;
  if ((uVar12 & 7) != 0) {
    uVar15 = (ulonglong)*(byte *)((longlong)param_1 + lVar13 + -8) << (0x38U - sVar16 & 0x3f) |
             uVar15;
  }
  puVar14 = (uint *)((longlong)((uVar15 | uVar19) << 8) >> 8);
  FUN_004465d8((double)(longlong)puVar14);
  return puVar14;
}

