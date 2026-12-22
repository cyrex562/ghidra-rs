
/* WARNING: Removing unreachable block (ram,0x00442568) */
/* WARNING: Removing unreachable block (ram,0x004422d4) */
/* WARNING: Removing unreachable block (ram,0x00442304) */

uint * __divei4(uint *param_1,uint *param_2,uint *param_3,ulonglong param_4)

{
  bool bVar1;
  ulonglong uVar2;
  int iVar3;
  uint *puVar4;
  byte bVar5;
  ulonglong uVar6;
  uint uVar7;
  char cVar10;
  int iVar9;
  longlong lVar8;
  uint *puVar11;
  ulonglong uVar12;
  uint *puVar13;
  uint uVar16;
  longlong lVar14;
  longlong lVar15;
  uint *puVar17;
  uint uVar18;
  ulonglong uVar19;
  uint uVar20;
  ulonglong uVar21;
  uint uVar22;
  ulonglong uVar23;
  uint auStackX_7fb [170];
  
  if (param_4 == 0) {
    uVar2 = 1;
  }
  else {
    cVar10 = '\x10';
    if ((int)((param_4 + 7 & 0x1fff8) >> 3) != 1) {
      cVar10 = '\0';
      __clzdi2();
    }
    uVar23 = 1L << (0x10U - cVar10 & 0x1f) & 0xffffffff0001ffff;
    uVar2 = 0x10;
    if ((uint)uVar23 < 0x10) {
      uVar2 = uVar23;
    }
  }
  uVar23 = (((param_4 & 0xfff8) >> 3) + (ulonglong)((param_4 & 7) != 0) + uVar2) - 1 & -uVar2;
  uVar20 = *param_2;
  uVar22 = *param_3;
  uVar2 = uVar23 & 0xffff;
  uVar21 = uVar2 >> 2;
  if ((0x7fffffff < uVar20) && ((uVar23 & 0xffff) != 0)) {
    uVar7 = 1;
    uVar6 = 1;
    if (1 < uVar21) {
      uVar6 = uVar21;
    }
    puVar4 = param_2 + uVar21;
    do {
      puVar4 = puVar4 + -1;
      uVar18 = (*puVar4 ^ 0xffffffff) + uVar7;
      uVar7 = (uint)(uVar18 < (*puVar4 ^ 0xffffffff));
      *puVar4 = uVar18;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  if ((uVar22 < 0x80000000) || ((uVar23 & 0xffff) == 0)) {
    if ((uVar23 & 0xffff) == 0) goto LAB_00442478;
  }
  else {
    uVar7 = 1;
    uVar23 = 1;
    if (1 < uVar21) {
      uVar23 = uVar21;
    }
    puVar4 = param_3 + uVar21;
    do {
      puVar4 = puVar4 + -1;
      uVar18 = (*puVar4 ^ 0xffffffff) + uVar7;
      uVar7 = (uint)(uVar18 < (*puVar4 ^ 0xffffffff));
      *puVar4 = uVar18;
      uVar23 = uVar23 - 1;
    } while (uVar23 != 0);
  }
  puVar4 = param_1;
  do {
    *puVar4 = 0;
    uVar2 = uVar2 - 4;
    puVar4 = puVar4 + 1;
  } while (uVar2 != 0);
LAB_00442478:
  uVar7 = *param_2;
  uVar23 = uVar21 - 1;
  uVar2 = uVar23;
  if (uVar7 == 0) {
    puVar4 = param_2;
    do {
      puVar4 = puVar4 + 1;
      if (uVar2 == 0) goto LAB_004424e8;
      uVar7 = *puVar4;
      uVar2 = uVar2 - 1;
    } while (uVar7 == 0);
  }
  uVar6 = uVar23;
  if (*param_3 == 0) {
    puVar4 = param_3;
    do {
      puVar4 = puVar4 + 1;
      uVar6 = uVar6 - 1;
    } while (*puVar4 == 0);
  }
  if (uVar6 <= uVar2) {
    iVar9 = 0;
    __clzdi2();
    iVar3 = (0x20 - iVar9) * 0x4000000;
    uVar18 = iVar3 >> 0x1a;
    bVar5 = (byte)(iVar3 >> 0x1a);
    if (uVar6 != 0) {
      puVar4 = auStackX_7fb + (-0x801 - uVar6);
      param_3 = param_3 + (uVar21 - uVar6);
      uVar19 = uVar6;
      do {
        uVar19 = uVar19 - 1;
        uVar16 = 0;
        if (uVar18 < 0x80000000) {
          uVar16 = *param_3 >> (bVar5 & 0x1f);
        }
        *puVar4 = uVar16 | param_3[-1] << ((byte)iVar9 & 0x1f);
        puVar4 = puVar4 + 1;
        param_3 = param_3 + 1;
      } while (uVar19 != 0);
    }
    uVar16 = 0;
    if (uVar18 < 0x80000000) {
      uVar16 = uVar7 >> (bVar5 & 0x1f);
    }
    auStackX_7fb[-1 - uVar2] = uVar16;
    if (uVar2 != 0) {
      puVar4 = auStackX_7fb + -uVar2;
      param_2 = param_2 + (uVar21 - uVar2);
      uVar19 = uVar2;
      do {
        uVar19 = uVar19 - 1;
        uVar7 = 0;
        if (uVar18 < 0x80000000) {
          uVar7 = *param_2 >> (bVar5 & 0x1f);
        }
        *puVar4 = uVar7 | param_2[-1] << ((byte)iVar9 & 0x1f);
        puVar4 = puVar4 + 1;
        param_2 = param_2 + 1;
      } while (uVar19 != 0);
    }
    uVar19 = (ulonglong)auStackX_7fb[-0x801 - uVar6];
    puVar4 = auStackX_7fb + (uVar6 - uVar2);
    lVar8 = uVar2 - uVar6;
    do {
      lVar14 = lVar8 + uVar6;
      uVar2 = CONCAT44(auStackX_7fb[-lVar14 + -1],auStackX_7fb[-lVar14]) / uVar19;
      uVar12 = CONCAT44(auStackX_7fb[-lVar14 + -1],auStackX_7fb[-lVar14]) - uVar2 * uVar19;
      if (uVar6 == 0) {
        do {
          if (uVar2 < 0x100000000) break;
          uVar12 = uVar12 + uVar19;
          uVar2 = uVar2 - 1;
        } while (uVar12 < 0x100000000);
      }
      else {
        do {
          if ((uVar2 < 0x100000000) &&
             (uVar2 * auStackX_7fb[-0x800 - uVar6] <=
              (uVar12 << 0x20 | (ulonglong)auStackX_7fb[1 - lVar14]))) break;
          uVar12 = uVar12 + uVar19;
          uVar2 = uVar2 - 1;
        } while (uVar12 < 0x100000000);
      }
      lVar15 = 0;
      puVar11 = auStackX_7fb + -lVar14 + -1;
      uVar12 = 0xffffffffffffffff;
      puVar13 = auStackX_7fb + -0x801;
      puVar17 = puVar4;
      do {
        uVar7 = *puVar13;
        lVar14 = (ulonglong)*puVar17 - (lVar15 + (uVar2 * uVar7 & 0xffffffff));
        *puVar17 = (uint)lVar14;
        lVar15 = (uVar2 * uVar7 >> 0x20) - (lVar14 >> 0x20);
        uVar12 = uVar12 + 1;
        puVar17 = puVar17 + -1;
        puVar13 = puVar13 + -1;
      } while (uVar6 != uVar12);
      uVar7 = *puVar11;
      *puVar11 = (uint)((ulonglong)uVar7 - lVar15);
      param_1[uVar23 - lVar8] = (uint)uVar2;
      if ((longlong)((ulonglong)uVar7 - lVar15) < 0) {
        lVar15 = 0;
        uVar12 = 0;
        param_1[uVar23 - lVar8] = (uint)uVar2 - 1;
        lVar14 = uVar6 + 1;
        do {
          uVar2 = uVar12 + *(uint *)((longlong)puVar4 + lVar15) +
                  (ulonglong)*(uint *)((longlong)(auStackX_7fb + -0x801) + lVar15);
          *(int *)((longlong)puVar4 + lVar15) = (int)uVar2;
          uVar12 = uVar2 >> 0x20;
          lVar14 = lVar14 + -1;
          lVar15 = lVar15 + -4;
        } while (lVar14 != 0);
        *puVar11 = *puVar11 + (int)(uVar2 >> 0x20);
      }
      puVar4 = puVar4 + 1;
      bVar1 = lVar8 != 0;
      lVar8 = lVar8 + -1;
    } while (bVar1);
  }
LAB_004424e8:
  if (0x7fffffff < (uVar22 ^ uVar20)) {
    uVar20 = 1;
    uVar2 = 1;
    if (1 < uVar21) {
      uVar2 = uVar21;
    }
    param_1 = param_1 + (uVar21 - 1);
    do {
      uVar22 = (*param_1 ^ 0xffffffff) + uVar20;
      uVar20 = (uint)(uVar22 < (*param_1 ^ 0xffffffff));
      *param_1 = uVar22;
      uVar2 = uVar2 - 1;
      param_1 = param_1 + -1;
    } while (uVar2 != 0);
  }
  return param_1;
}

