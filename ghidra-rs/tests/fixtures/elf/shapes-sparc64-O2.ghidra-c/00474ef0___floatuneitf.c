
/* WARNING: Removing unreachable block (ram,0x00475014) */
/* WARNING: Removing unreachable block (ram,0x00475064) */
/* WARNING: Removing unreachable block (ram,0x004750c4) */
/* WARNING: Removing unreachable block (ram,0x00475360) */
/* WARNING: Removing unreachable block (ram,0x00474ef0) */
/* WARNING: Removing unreachable block (ram,0x00475358) */
/* WARNING: Removing unreachable block (ram,0x00474fec) */
/* WARNING: Removing unreachable block (ram,0x0047503c) */
/* WARNING: Removing unreachable block (ram,0x00474f30) */

int * __floatuneitf(int *param_1,ulonglong param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  uint3 uVar5;
  uint5 uVar6;
  uint6 uVar7;
  uint7 uVar8;
  uint3 uVar9;
  uint5 uVar10;
  uint6 uVar11;
  ulonglong uVar12;
  char cVar14;
  ulonglong uVar13;
  longlong lVar15;
  ulonglong uVar16;
  int *piVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  undefined1 local_res7df [708];
  
  if (param_2 == 0) {
    uVar12 = 1;
  }
  else {
    cVar14 = '\x10';
    if ((int)((param_2 + 7 & 0x1fff8) >> 3) != 1) {
      cVar14 = '\0';
      __clzdi2();
    }
    uVar16 = 1L << (0x10U - cVar14 & 0x1f) & 0xffffffff0001ffff;
    uVar12 = 0x10;
    if ((uint)uVar16 < 0x10) {
      uVar12 = uVar16;
    }
  }
  uVar16 = (((param_2 & 0xfff8) >> 3) + (ulonglong)((param_2 & 7) != 0) + uVar12) - 1 & -uVar12;
  uVar19 = uVar16 & 0xffff;
  uVar12 = uVar19 >> 2;
  if (uVar12 < 2) {
    if (uVar12 == 0) {
      return (int *)&_LCPI294_0;
    }
    if (uVar12 == 1) {
      _Qp_uitoq(local_res7df,*param_1);
      return param_1;
    }
  }
  else {
    if (uVar12 == 2) {
      uVar3 = param_1[1];
      _Qp_uxtoq(local_res7df + 0x10,*(undefined8 *)param_1);
      return (int *)(ulonglong)uVar3;
    }
    if (uVar12 == 3) {
      uVar3 = param_1[1];
      __floatuntitf(*param_1,*(undefined8 *)(param_1 + 1));
      return (int *)((ulonglong)uVar3 << 0x20);
    }
    if (uVar12 == 4) {
      uVar3 = param_1[3];
      __floatuntitf(*(undefined8 *)param_1,*(undefined8 *)(param_1 + 2));
      return (int *)(ulonglong)uVar3;
    }
  }
  if ((uVar16 & 0xffff) == 0) {
    lVar15 = 0;
  }
  else {
    lVar15 = 0;
    piVar17 = param_1;
    do {
      uVar12 = uVar12 - 1;
      iVar4 = *piVar17;
      uVar13 = 0x20;
      if (iVar4 != 0) {
        uVar13 = 0;
        __clzdi2();
      }
      lVar15 = lVar15 + (uVar13 & 0xffffffff);
    } while ((iVar4 == 0) && (piVar17 = piVar17 + 1, uVar12 != 0));
  }
  uVar12 = uVar19 * 8 - lVar15;
  uVar13 = uVar12 - 0x73;
  if (uVar12 < uVar13) {
    uVar13 = 0;
  }
  uVar12 = uVar13 >> 5;
  if (uVar12 != 0) {
    lVar15 = uVar12 << 2;
    piVar17 = (int *)(uVar19 + (longlong)param_1);
    uVar18 = 1;
    do {
      piVar17 = piVar17 + -1;
      if (*piVar17 != 0) goto LAB_00475174;
      lVar15 = lVar15 + -4;
    } while (lVar15 != 0);
  }
  uVar18 = 0;
  if ((*(uint *)((longlong)param_1 + (uVar12 ^ 0xffffffffffffffff) * 4 + uVar19) &
      ~(uint)(-1L << ((byte)uVar13 & 0x1f))) != 0) {
    uVar18 = 1;
  }
LAB_00475174:
  if ((uVar16 & 0xffff) == 0) {
    param_1 = (int *)0x1;
  }
  lVar15 = uVar19 - (uVar13 >> 3);
  bVar1 = *(byte *)((longlong)param_1 + lVar15 + -0xf);
  bVar2 = *(byte *)((longlong)param_1 + lVar15 + -7);
  uVar5 = CONCAT12(*(undefined1 *)((longlong)param_1 + lVar15 + -5),
                   CONCAT11(*(undefined1 *)((longlong)param_1 + lVar15 + -6),bVar2));
  uVar6 = CONCAT14(*(undefined1 *)((longlong)param_1 + lVar15 + -3),
                   CONCAT13(*(undefined1 *)((longlong)param_1 + lVar15 + -4),uVar5));
  uVar7 = CONCAT15(*(undefined1 *)((longlong)param_1 + lVar15 + -2),uVar6);
  uVar8 = CONCAT16(*(undefined1 *)((longlong)param_1 + lVar15 + -1),uVar7);
  uVar9 = CONCAT12(*(undefined1 *)((longlong)param_1 + lVar15 + -0xd),
                   CONCAT11(*(undefined1 *)((longlong)param_1 + lVar15 + -0xe),bVar1));
  uVar10 = CONCAT14(*(undefined1 *)((longlong)param_1 + lVar15 + -0xb),
                    CONCAT13(*(undefined1 *)((longlong)param_1 + lVar15 + -0xc),uVar9));
  uVar11 = CONCAT15(*(undefined1 *)((longlong)param_1 + lVar15 + -10),uVar10);
  uVar16 = ((ulonglong)bVar1 << 0x38 | ((ulonglong)uVar9 & 0xff00) << 0x28 |
            ((ulonglong)uVar10 & 0xff0000) << 0x18 | ((ulonglong)uVar11 & 0xff000000) << 8 |
           (ulonglong)(uVar10 >> 8) & 0xff000000 | (ulonglong)(uVar11 >> 0x18) & 0xff0000 |
           (ulonglong)*(byte *)((longlong)param_1 + lVar15 + -9) << 8) >> 8;
  bVar1 = (byte)(uVar13 & 7);
  uVar12 = uVar16 >> bVar1;
  if (5 < (uint)(uVar13 & 7)) {
    uVar12 = (ulonglong)*(byte *)((longlong)param_1 + lVar15 + -0x10) <<
             (0x73 - ((byte)uVar13 + 3 & 7) & 0x3f) | uVar12;
  }
  __floatuntitf(uVar12 & 0x7ffffffffffff,
                (((ulonglong)bVar2 << 0x38 | ((ulonglong)uVar5 & 0xff00) << 0x28 |
                  ((ulonglong)uVar6 & 0xff0000) << 0x18 | ((ulonglong)uVar8 & 0xff000000) << 8 |
                 (ulonglong)(uVar6 >> 8) & 0xff000000 | (ulonglong)(uVar7 >> 0x18) & 0xff0000 |
                 (ulonglong)(uVar8 >> 0x28) & 0xff00) >> 8 |
                (ulonglong)*(byte *)((longlong)param_1 + lVar15 + -8) << 0x38) >> bVar1 |
                (uVar16 << 1) << (bVar1 ^ 0x3f) | uVar18);
  FUN_004461d4();
  return (int *)0x7ffffffffffff;
}

