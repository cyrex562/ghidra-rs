
/* WARNING: Removing unreachable block (ram,0x004431ec) */
/* WARNING: Removing unreachable block (ram,0x00442f2c) */
/* WARNING: Removing unreachable block (ram,0x00442f5c) */

uint * __divei5(uint *param_1,uint *param_2,uint *param_3,uint *param_4,ulonglong param_5)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  int iVar4;
  uint *puVar5;
  byte bVar6;
  ulonglong uVar7;
  uint uVar8;
  char cVar10;
  int iVar9;
  uint *puVar11;
  ulonglong uVar12;
  uint *puVar13;
  uint uVar16;
  longlong lVar14;
  longlong lVar15;
  uint *puVar17;
  longlong lVar18;
  uint uVar19;
  ulonglong uVar20;
  uint uVar21;
  ulonglong uVar22;
  uint uVar23;
  uint auStackX_7fb [170];
  
  if (param_5 == 0) {
    uVar3 = 1;
  }
  else {
    cVar10 = '\x10';
    if ((int)((param_5 + 7 & 0x1fff8) >> 3) != 1) {
      cVar10 = '\0';
      __clzdi2();
    }
    uVar2 = 1L << (0x10U - cVar10 & 0x1f) & 0xffffffff0001ffff;
    uVar3 = 0x10;
    if ((uint)uVar2 < 0x10) {
      uVar3 = uVar2;
    }
  }
  uVar2 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar3) - 1 & -uVar3;
  uVar21 = *param_2;
  uVar23 = *param_3;
  uVar3 = uVar2 & 0xffff;
  uVar22 = uVar3 >> 2;
  if ((0x7fffffff < uVar21) && ((uVar2 & 0xffff) != 0)) {
    uVar8 = 1;
    uVar7 = 1;
    if (1 < uVar22) {
      uVar7 = uVar22;
    }
    puVar5 = param_4 + (uVar22 - 1);
    puVar13 = param_2 + (uVar22 - 1);
    do {
      uVar19 = (*puVar13 ^ 0xffffffff) + uVar8;
      uVar8 = (uint)(uVar19 < (*puVar13 ^ 0xffffffff));
      *puVar5 = uVar19;
      uVar7 = uVar7 - 1;
      puVar5 = puVar5 + -1;
      puVar13 = puVar13 + -1;
    } while (uVar7 != 0);
  }
  if ((int)uVar23 < 0) {
    puVar5 = (uint *)((longlong)param_4 + uVar3);
    if ((uVar2 & 0xffff) == 0) {
      if ((int)uVar21 < 0) {
        param_2 = param_4;
      }
      param_3 = puVar5;
      goto LAB_004430dc;
    }
    uVar8 = 1;
    uVar2 = 1;
    if (1 < uVar22) {
      uVar2 = uVar22;
    }
    lVar18 = uVar22 * 4 + uVar3;
    param_3 = param_3 + uVar22;
    do {
      param_3 = param_3 + -1;
      lVar18 = lVar18 + -4;
      uVar19 = (*param_3 ^ 0xffffffff) + uVar8;
      uVar8 = (uint)(uVar19 < (*param_3 ^ 0xffffffff));
      *(uint *)((longlong)param_4 + lVar18) = uVar19;
      uVar2 = uVar2 - 1;
    } while (uVar2 != 0);
    if ((int)uVar21 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if ((int)uVar21 < 0) {
      param_2 = param_4;
    }
    puVar5 = param_3;
    if ((uVar2 & 0xffff) == 0) goto LAB_004430dc;
  }
  puVar13 = param_1;
  do {
    *puVar13 = 0;
    uVar3 = uVar3 - 4;
    puVar13 = puVar13 + 1;
    param_3 = puVar5;
  } while (uVar3 != 0);
LAB_004430dc:
  uVar8 = *param_2;
  uVar2 = uVar22 - 1;
  uVar3 = uVar2;
  if (uVar8 == 0) {
    puVar5 = param_2;
    do {
      puVar5 = puVar5 + 1;
      if (uVar3 == 0) goto LAB_0044316c;
      uVar8 = *puVar5;
      uVar3 = uVar3 - 1;
    } while (uVar8 == 0);
  }
  uVar7 = uVar2;
  if (*param_3 == 0) {
    puVar5 = param_3;
    do {
      puVar5 = puVar5 + 1;
      uVar7 = uVar7 - 1;
    } while (*puVar5 == 0);
  }
  if (uVar7 <= uVar3) {
    iVar9 = 0;
    __clzdi2();
    iVar4 = (0x20 - iVar9) * 0x4000000;
    uVar19 = iVar4 >> 0x1a;
    bVar6 = (byte)(iVar4 >> 0x1a);
    if (uVar7 != 0) {
      puVar5 = auStackX_7fb + (-0x801 - uVar7);
      param_3 = param_3 + (uVar22 - uVar7);
      uVar20 = uVar7;
      do {
        uVar20 = uVar20 - 1;
        uVar16 = 0;
        if (uVar19 < 0x80000000) {
          uVar16 = *param_3 >> (bVar6 & 0x1f);
        }
        *puVar5 = uVar16 | param_3[-1] << ((byte)iVar9 & 0x1f);
        puVar5 = puVar5 + 1;
        param_3 = param_3 + 1;
      } while (uVar20 != 0);
    }
    uVar16 = 0;
    if (uVar19 < 0x80000000) {
      uVar16 = uVar8 >> (bVar6 & 0x1f);
    }
    auStackX_7fb[-1 - uVar3] = uVar16;
    if (uVar3 != 0) {
      puVar5 = auStackX_7fb + -uVar3;
      param_2 = param_2 + (uVar22 - uVar3);
      uVar20 = uVar3;
      do {
        uVar20 = uVar20 - 1;
        uVar8 = 0;
        if (uVar19 < 0x80000000) {
          uVar8 = *param_2 >> (bVar6 & 0x1f);
        }
        *puVar5 = uVar8 | param_2[-1] << ((byte)iVar9 & 0x1f);
        puVar5 = puVar5 + 1;
        param_2 = param_2 + 1;
      } while (uVar20 != 0);
    }
    uVar20 = (ulonglong)auStackX_7fb[-0x801 - uVar7];
    puVar5 = auStackX_7fb + (uVar7 - uVar3);
    lVar18 = uVar3 - uVar7;
    do {
      lVar14 = lVar18 + uVar7;
      uVar3 = CONCAT44(auStackX_7fb[-lVar14 + -1],auStackX_7fb[-lVar14]) / uVar20;
      uVar12 = CONCAT44(auStackX_7fb[-lVar14 + -1],auStackX_7fb[-lVar14]) - uVar3 * uVar20;
      if (uVar7 == 0) {
        do {
          if (uVar3 < 0x100000000) break;
          uVar12 = uVar12 + uVar20;
          uVar3 = uVar3 - 1;
        } while (uVar12 < 0x100000000);
      }
      else {
        do {
          if ((uVar3 < 0x100000000) &&
             (uVar3 * auStackX_7fb[-0x800 - uVar7] <=
              (uVar12 << 0x20 | (ulonglong)auStackX_7fb[1 - lVar14]))) break;
          uVar12 = uVar12 + uVar20;
          uVar3 = uVar3 - 1;
        } while (uVar12 < 0x100000000);
      }
      lVar15 = 0;
      puVar11 = auStackX_7fb + -lVar14 + -1;
      uVar12 = 0xffffffffffffffff;
      puVar13 = auStackX_7fb + -0x801;
      puVar17 = puVar5;
      do {
        uVar8 = *puVar13;
        lVar14 = (ulonglong)*puVar17 - (lVar15 + (uVar3 * uVar8 & 0xffffffff));
        *puVar17 = (uint)lVar14;
        lVar15 = (uVar3 * uVar8 >> 0x20) - (lVar14 >> 0x20);
        uVar12 = uVar12 + 1;
        puVar17 = puVar17 + -1;
        puVar13 = puVar13 + -1;
      } while (uVar7 != uVar12);
      uVar8 = *puVar11;
      *puVar11 = (uint)((ulonglong)uVar8 - lVar15);
      param_1[uVar2 - lVar18] = (uint)uVar3;
      if ((longlong)((ulonglong)uVar8 - lVar15) < 0) {
        lVar15 = 0;
        uVar12 = 0;
        param_1[uVar2 - lVar18] = (uint)uVar3 - 1;
        lVar14 = uVar7 + 1;
        do {
          uVar3 = uVar12 + *(uint *)((longlong)puVar5 + lVar15) +
                  (ulonglong)*(uint *)((longlong)(auStackX_7fb + -0x801) + lVar15);
          *(int *)((longlong)puVar5 + lVar15) = (int)uVar3;
          uVar12 = uVar3 >> 0x20;
          lVar14 = lVar14 + -1;
          lVar15 = lVar15 + -4;
        } while (lVar14 != 0);
        *puVar11 = *puVar11 + (int)(uVar3 >> 0x20);
      }
      puVar5 = puVar5 + 1;
      bVar1 = lVar18 != 0;
      lVar18 = lVar18 + -1;
    } while (bVar1);
  }
LAB_0044316c:
  if (0x7fffffff < (uVar23 ^ uVar21)) {
    uVar21 = 1;
    uVar3 = 1;
    if (1 < uVar22) {
      uVar3 = uVar22;
    }
    param_1 = param_1 + (uVar22 - 1);
    do {
      uVar23 = (*param_1 ^ 0xffffffff) + uVar21;
      uVar21 = (uint)(uVar23 < (*param_1 ^ 0xffffffff));
      *param_1 = uVar23;
      uVar3 = uVar3 - 1;
      param_1 = param_1 + -1;
    } while (uVar3 != 0);
  }
  return param_1;
}

