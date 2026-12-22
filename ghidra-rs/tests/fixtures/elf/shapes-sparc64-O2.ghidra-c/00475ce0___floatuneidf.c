
/* WARNING: Removing unreachable block (ram,0x00475ddc) */
/* WARNING: Removing unreachable block (ram,0x00476124) */
/* WARNING: Removing unreachable block (ram,0x00475ce0) */
/* WARNING: Removing unreachable block (ram,0x00475f00) */
/* WARNING: Removing unreachable block (ram,0x00475eb0) */
/* WARNING: Removing unreachable block (ram,0x00475d20) */

int * __floatuneidf(int *param_1,ulonglong param_2)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  uint3 uVar4;
  uint5 uVar5;
  uint6 uVar6;
  uint7 uVar7;
  ulonglong uVar8;
  char cVar10;
  ulonglong uVar9;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  int *piVar14;
  ulonglong uVar15;
  undefined1 local_res7e7 [700];
  
  if (param_2 == 0) {
    uVar8 = 1;
  }
  else {
    cVar10 = '\x10';
    if ((int)((param_2 + 7 & 0x1fff8) >> 3) != 1) {
      cVar10 = '\0';
      __clzdi2();
    }
    uVar11 = 1L << (0x10U - cVar10 & 0x1f) & 0xffffffff0001ffff;
    uVar8 = 0x10;
    if ((uint)uVar11 < 0x10) {
      uVar8 = uVar11;
    }
  }
  uVar12 = (((param_2 & 0xfff8) >> 3) + (ulonglong)((param_2 & 7) != 0) + uVar8) - 1 & -uVar8;
  uVar11 = uVar12 & 0xffff;
  uVar8 = uVar11 >> 2;
  if (uVar8 < 2) {
    if (uVar8 == 0) {
      fzerod();
      return param_1;
    }
    if (uVar8 == 1) {
      *(int *)((ulonglong)local_res7e7 | 4) = *param_1;
      return (int *)&_LCPI302_1;
    }
  }
  else {
    if (uVar8 == 2) {
      return (int *)((ulonglong)(uint)param_1[1] | 0x4330000000000000);
    }
    if (uVar8 == 3) {
      uVar2 = param_1[1];
      __floatuntidf(*param_1,*(undefined8 *)(param_1 + 1));
      return (int *)((ulonglong)uVar2 << 0x20);
    }
    if (uVar8 == 4) {
      uVar2 = param_1[3];
      __floatuntidf(*(undefined8 *)param_1,*(undefined8 *)(param_1 + 2));
      return (int *)(ulonglong)uVar2;
    }
  }
  if ((uVar12 & 0xffff) == 0) {
    lVar13 = 0;
  }
  else {
    lVar13 = 0;
    piVar14 = param_1;
    do {
      uVar8 = uVar8 - 1;
      iVar3 = *piVar14;
      uVar9 = 0x20;
      if (iVar3 != 0) {
        uVar9 = 0;
        __clzdi2();
      }
      lVar13 = lVar13 + (uVar9 & 0xffffffff);
    } while ((iVar3 == 0) && (piVar14 = piVar14 + 1, uVar8 != 0));
  }
  uVar9 = uVar11 * 8 - lVar13;
  uVar8 = uVar9 - 0x37;
  if (uVar9 < uVar8) {
    uVar8 = 0;
  }
  uVar9 = uVar8 >> 5;
  if (uVar9 != 0) {
    lVar13 = uVar9 << 2;
    piVar14 = (int *)(uVar11 + (longlong)param_1);
    uVar15 = 1;
    do {
      piVar14 = piVar14 + -1;
      if (*piVar14 != 0) goto LAB_00475fb0;
      lVar13 = lVar13 + -4;
    } while (lVar13 != 0);
  }
  uVar15 = 0;
  if ((*(uint *)((longlong)param_1 + (uVar9 ^ 0xffffffffffffffff) * 4 + uVar11) &
      ~(uint)(-1L << ((byte)uVar8 & 0x1f))) != 0) {
    uVar15 = 1;
  }
LAB_00475fb0:
  if ((uVar12 & 0xffff) == 0) {
    param_1 = (int *)0x1;
  }
  lVar13 = uVar11 - (uVar8 >> 3);
  bVar1 = *(byte *)((longlong)param_1 + lVar13 + -7);
  uVar4 = CONCAT12(*(undefined1 *)((longlong)param_1 + lVar13 + -5),
                   CONCAT11(*(undefined1 *)((longlong)param_1 + lVar13 + -6),bVar1));
  uVar5 = CONCAT14(*(undefined1 *)((longlong)param_1 + lVar13 + -3),
                   CONCAT13(*(undefined1 *)((longlong)param_1 + lVar13 + -4),uVar4));
  uVar6 = CONCAT15(*(undefined1 *)((longlong)param_1 + lVar13 + -2),uVar5);
  uVar7 = CONCAT16(*(undefined1 *)((longlong)param_1 + lVar13 + -1),uVar6);
  uVar11 = (((ulonglong)bVar1 << 0x38 | ((ulonglong)uVar4 & 0xff00) << 0x28 |
             ((ulonglong)uVar5 & 0xff0000) << 0x18 | ((ulonglong)uVar7 & 0xff000000) << 8 |
            (ulonglong)(uVar7 >> 0x28) & 0xff00 |
            (ulonglong)(uVar5 >> 8) & 0xff000000 | (ulonglong)(uVar6 >> 0x18) & 0xff0000) >> 8) >>
           (sbyte)(uVar8 & 7);
  if (1 < (uint)(uVar8 & 7)) {
    uVar11 = (ulonglong)*(byte *)((longlong)param_1 + (lVar13 - ((uVar8 & 6) + 0x3e >> 3))) <<
             ((byte)uVar8 - 1 & 7 ^ 0x37) | uVar11;
  }
  piVar14 = (int *)(uVar11 & 0xffffffff | uVar15 | 0x4330000000000000);
  FUN_004465d8((double)piVar14 +
               ((double)((uVar11 & 0x7fffff00000000) >> 0x20 | 0x4530000000000000) -
               1.9342813118337666e+25));
  return piVar14;
}

