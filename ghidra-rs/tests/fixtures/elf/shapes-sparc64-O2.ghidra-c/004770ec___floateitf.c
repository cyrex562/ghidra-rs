
/* WARNING: Removing unreachable block (ram,0x00477210) */
/* WARNING: Removing unreachable block (ram,0x00477260) */
/* WARNING: Removing unreachable block (ram,0x004772c8) */
/* WARNING: Removing unreachable block (ram,0x0047755c) */
/* WARNING: Removing unreachable block (ram,0x004770ec) */
/* WARNING: Removing unreachable block (ram,0x00477554) */
/* WARNING: Removing unreachable block (ram,0x004771e8) */
/* WARNING: Removing unreachable block (ram,0x00477238) */
/* WARNING: Removing unreachable block (ram,0x0047712c) */

int * __floateitf(int *param_1,ulonglong param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  bool bVar6;
  uint3 uVar7;
  uint5 uVar8;
  uint6 uVar9;
  uint7 uVar10;
  uint3 uVar11;
  uint5 uVar12;
  uint6 uVar13;
  longlong lVar14;
  char cVar16;
  ulonglong uVar15;
  int *piVar17;
  ulonglong uVar18;
  longlong lVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  undefined1 local_res7df [708];
  
  if (param_2 == 0) {
    uVar18 = 1;
  }
  else {
    cVar16 = '\x10';
    if ((int)((param_2 + 7 & 0x1fff8) >> 3) != 1) {
      cVar16 = '\0';
      __clzdi2();
    }
    uVar21 = 1L << (0x10U - cVar16 & 0x1f) & 0xffffffff0001ffff;
    uVar18 = 0x10;
    if ((uint)uVar21 < 0x10) {
      uVar18 = uVar21;
    }
  }
  uVar18 = (((param_2 & 0xfff8) >> 3) + (ulonglong)((param_2 & 7) != 0) + uVar18) - 1 & -uVar18;
  uVar23 = uVar18 & 0xffff;
  uVar21 = uVar23 >> 2;
  if (uVar21 < 2) {
    if (uVar21 == 0) {
      return (int *)&_LCPI314_0;
    }
    if (uVar21 == 1) {
      _Qp_itoq(local_res7df,*param_1);
      return param_1;
    }
  }
  else {
    if (uVar21 == 2) {
      uVar3 = param_1[1];
      _Qp_xtoq(local_res7df + 0x10,*(undefined8 *)param_1);
      return (int *)(ulonglong)uVar3;
    }
    if (uVar21 == 3) {
      uVar3 = param_1[1];
      __floattitf((longlong)*param_1,*(undefined8 *)(param_1 + 1));
      return (int *)((ulonglong)uVar3 << 0x20);
    }
    if (uVar21 == 4) {
      uVar3 = param_1[3];
      __floattitf(*(undefined8 *)param_1,*(undefined8 *)(param_1 + 2));
      return (int *)(ulonglong)uVar3;
    }
  }
  if ((uVar18 & 0xffff) == 0) {
    lVar19 = 0;
  }
  else {
    iVar4 = *param_1;
    lVar19 = 0;
    lVar14 = uVar21 - 1;
    piVar17 = param_1;
    do {
      iVar5 = *piVar17;
      uVar15 = 0x20;
      if (iVar5 != iVar4 >> 0x1f) {
        uVar15 = 0;
        __clzdi2();
      }
      lVar19 = lVar19 + (uVar15 & 0xffffffff);
      if (iVar5 != iVar4 >> 0x1f) break;
      piVar17 = piVar17 + 1;
      bVar6 = lVar14 != 0;
      lVar14 = lVar14 + -1;
    } while (bVar6);
  }
  uVar15 = (uVar23 << 3 | 1) - lVar19;
  uVar20 = uVar15 - 0x74;
  if (uVar15 < uVar20) {
    uVar20 = 0;
  }
  uVar15 = uVar20 >> 5;
  if (uVar15 != 0) {
    lVar19 = uVar15 << 2;
    piVar17 = param_1 + uVar21;
    uVar22 = 1;
    do {
      piVar17 = piVar17 + -1;
      if (*piVar17 != 0) goto LAB_0047737c;
      lVar19 = lVar19 + -4;
    } while (lVar19 != 0);
  }
  uVar22 = 0;
  if ((param_1[(uVar21 - 1) - uVar15] & ~(uint)(-1L << ((byte)uVar20 & 0x1f))) != 0) {
    uVar22 = 1;
  }
LAB_0047737c:
  if ((uVar18 & 0xffff) == 0) {
    param_1 = (int *)0x1;
  }
  lVar19 = uVar23 - (uVar20 >> 3);
  bVar1 = *(byte *)((longlong)param_1 + lVar19 + -0xf);
  bVar2 = *(byte *)((longlong)param_1 + lVar19 + -7);
  uVar7 = CONCAT12(*(undefined1 *)((longlong)param_1 + lVar19 + -5),
                   CONCAT11(*(undefined1 *)((longlong)param_1 + lVar19 + -6),bVar2));
  uVar8 = CONCAT14(*(undefined1 *)((longlong)param_1 + lVar19 + -3),
                   CONCAT13(*(undefined1 *)((longlong)param_1 + lVar19 + -4),uVar7));
  uVar9 = CONCAT15(*(undefined1 *)((longlong)param_1 + lVar19 + -2),uVar8);
  uVar10 = CONCAT16(*(undefined1 *)((longlong)param_1 + lVar19 + -1),uVar9);
  uVar11 = CONCAT12(*(undefined1 *)((longlong)param_1 + lVar19 + -0xd),
                    CONCAT11(*(undefined1 *)((longlong)param_1 + lVar19 + -0xe),bVar1));
  uVar12 = CONCAT14(*(undefined1 *)((longlong)param_1 + lVar19 + -0xb),
                    CONCAT13(*(undefined1 *)((longlong)param_1 + lVar19 + -0xc),uVar11));
  uVar13 = CONCAT15(*(undefined1 *)((longlong)param_1 + lVar19 + -10),uVar12);
  uVar21 = ((ulonglong)bVar1 << 0x38 | ((ulonglong)uVar11 & 0xff00) << 0x28 |
            ((ulonglong)uVar12 & 0xff0000) << 0x18 | ((ulonglong)uVar13 & 0xff000000) << 8 |
           (ulonglong)(uVar12 >> 8) & 0xff000000 | (ulonglong)(uVar13 >> 0x18) & 0xff0000 |
           (ulonglong)*(byte *)((longlong)param_1 + lVar19 + -9) << 8) >> 8;
  uVar18 = uVar20 & 7;
  bVar1 = (byte)uVar18;
  uVar23 = uVar21 >> bVar1;
  if (4 < (uint)uVar18) {
    uVar23 = (ulonglong)*(byte *)((longlong)param_1 + (lVar19 - (uVar18 + 0x7b >> 3))) <<
             (0x74 - ((byte)uVar20 & 3) & 0x37) | uVar23;
  }
  __floattitf((longlong)(uVar23 << 0xc) >> 0xc,
              (((ulonglong)bVar2 << 0x38 | ((ulonglong)uVar7 & 0xff00) << 0x28 |
                ((ulonglong)uVar8 & 0xff0000) << 0x18 | ((ulonglong)uVar10 & 0xff000000) << 8 |
               (ulonglong)(uVar8 >> 8) & 0xff000000 | (ulonglong)(uVar9 >> 0x18) & 0xff0000 |
               (ulonglong)(uVar10 >> 0x28) & 0xff00) >> 8 |
              (ulonglong)*(byte *)((longlong)param_1 + lVar19 + -8) << 0x38) >> bVar1 |
              (uVar21 << 1) << (bVar1 ^ 0x3f) | uVar22);
  FUN_004461d4();
  return (int *)(uVar23 << 0xc);
}

