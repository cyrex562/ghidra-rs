
/* WARNING: Removing unreachable block (ram,0x00441a1c) */
/* WARNING: Removing unreachable block (ram,0x004418ec) */
/* WARNING: Removing unreachable block (ram,0x0044191c) */

undefined4 *
__udivei5(undefined4 *param_1,uint *param_2,int *param_3,undefined8 param_4,ulonglong param_5)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar6;
  byte bVar7;
  uint *puVar5;
  int *piVar8;
  char cVar12;
  int iVar11;
  byte bVar13;
  longlong lVar9;
  longlong lVar10;
  uint *puVar14;
  ulonglong uVar15;
  uint uVar16;
  ulonglong uVar17;
  longlong lVar18;
  uint *puVar19;
  uint *puVar20;
  ulonglong uVar21;
  undefined4 *puVar22;
  ulonglong uVar23;
  uint auStackX_7fb [170];
  
  if (param_5 == 0) {
    uVar15 = 1;
  }
  else {
    cVar12 = '\x10';
    if ((int)((param_5 + 7 & 0x1fff8) >> 3) != 1) {
      cVar12 = '\0';
      __clzdi2();
    }
    uVar4 = 1L << (0x10U - cVar12 & 0x1f) & 0xffffffff0001ffff;
    uVar15 = 0x10;
    if ((uint)uVar4 < 0x10) {
      uVar15 = uVar4;
    }
  }
  uVar21 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar15) - 1 & -uVar15;
  uVar4 = uVar21 & 0xffff;
  uVar15 = uVar4 >> 2;
  if ((uVar21 & 0xffff) != 0) {
    puVar22 = param_1;
    do {
      *puVar22 = 0;
      uVar4 = uVar4 - 4;
      puVar22 = puVar22 + 1;
    } while (uVar4 != 0);
  }
  uVar1 = *param_2;
  uVar21 = uVar15 - 1;
  uVar4 = uVar21;
  if (uVar1 == 0) {
    puVar5 = param_2;
    do {
      puVar5 = puVar5 + 1;
      if (uVar4 == 0) {
        return param_1;
      }
      uVar1 = *puVar5;
      uVar4 = uVar4 - 1;
    } while (uVar1 == 0);
  }
  uVar23 = uVar21;
  if (*param_3 == 0) {
    piVar8 = param_3;
    do {
      piVar8 = piVar8 + 1;
      uVar23 = uVar23 - 1;
    } while (*piVar8 == 0);
  }
  if (uVar23 <= uVar4) {
    iVar11 = 0;
    __clzdi2();
    iVar6 = (0x20 - iVar11) * 0x4000000;
    uVar3 = iVar6 >> 0x1a;
    bVar7 = (byte)(iVar6 >> 0x1a);
    bVar13 = (byte)iVar11;
    if (uVar23 != 0) {
      puVar5 = auStackX_7fb + (-0x801 - uVar23);
      if ((int)uVar3 < 0) {
        param_3 = param_3 + ((uVar15 - 1) - uVar23);
        uVar17 = uVar23;
        do {
          uVar17 = uVar17 - 1;
          *puVar5 = *param_3 << (bVar13 & 0x1f);
          puVar5 = puVar5 + 1;
          param_3 = param_3 + 1;
        } while (uVar17 != 0);
      }
      else {
        puVar14 = (uint *)(param_3 + (uVar15 - uVar23));
        uVar17 = uVar23;
        do {
          uVar17 = uVar17 - 1;
          *puVar5 = *puVar14 >> (bVar7 & 0x1f) | puVar14[-1] << (bVar13 & 0x1f);
          puVar5 = puVar5 + 1;
          puVar14 = puVar14 + 1;
        } while (uVar17 != 0);
      }
    }
    uVar16 = 0;
    if (uVar3 < 0x80000000) {
      uVar16 = uVar1 >> (bVar7 & 0x1f);
    }
    auStackX_7fb[-1 - uVar4] = uVar16;
    if (uVar4 != 0) {
      if ((int)uVar3 < 0) {
        puVar5 = auStackX_7fb + -uVar4;
        param_2 = param_2 + ((uVar15 - 1) - uVar4);
        uVar15 = uVar4;
        do {
          uVar15 = uVar15 - 1;
          *puVar5 = *param_2 << (bVar13 & 0x1f);
          puVar5 = puVar5 + 1;
          param_2 = param_2 + 1;
        } while (uVar15 != 0);
      }
      else {
        puVar5 = auStackX_7fb + -uVar4;
        param_2 = param_2 + (uVar15 - uVar4);
        uVar15 = uVar4;
        do {
          uVar15 = uVar15 - 1;
          *puVar5 = *param_2 >> (bVar7 & 0x1f) | param_2[-1] << (bVar13 & 0x1f);
          puVar5 = puVar5 + 1;
          param_2 = param_2 + 1;
        } while (uVar15 != 0);
      }
    }
    uVar15 = (ulonglong)auStackX_7fb[-0x801 - uVar23];
    puVar5 = auStackX_7fb + (uVar23 - uVar4);
    lVar18 = uVar4 - uVar23;
    do {
      lVar9 = lVar18 + uVar23;
      uVar4 = CONCAT44(auStackX_7fb[-lVar9 + -1],auStackX_7fb[-lVar9]) / uVar15;
      uVar17 = CONCAT44(auStackX_7fb[-lVar9 + -1],auStackX_7fb[-lVar9]) - uVar4 * uVar15;
      if (uVar23 == 0) {
        do {
          if (uVar4 < 0x100000000) break;
          uVar17 = uVar17 + uVar15;
          uVar4 = uVar4 - 1;
        } while (uVar17 < 0x100000000);
      }
      else {
        do {
          if ((uVar4 < 0x100000000) &&
             (uVar4 * auStackX_7fb[-0x800 - uVar23] <=
              (uVar17 << 0x20 | (ulonglong)auStackX_7fb[1 - lVar9]))) break;
          uVar17 = uVar17 + uVar15;
          uVar4 = uVar4 - 1;
        } while (uVar17 < 0x100000000);
      }
      lVar10 = 0;
      puVar19 = auStackX_7fb + -lVar9 + -1;
      uVar17 = 0xffffffffffffffff;
      puVar14 = puVar5;
      puVar20 = auStackX_7fb + -0x801;
      do {
        uVar1 = *puVar20;
        lVar9 = (ulonglong)*puVar14 - (lVar10 + (uVar4 * uVar1 & 0xffffffff));
        *puVar14 = (uint)lVar9;
        lVar10 = (uVar4 * uVar1 >> 0x20) - (lVar9 >> 0x20);
        uVar17 = uVar17 + 1;
        puVar14 = puVar14 + -1;
        puVar20 = puVar20 + -1;
      } while (uVar23 != uVar17);
      uVar1 = *puVar19;
      *puVar19 = (uint)((ulonglong)uVar1 - lVar10);
      param_1[uVar21 - lVar18] = (int)uVar4;
      if ((longlong)((ulonglong)uVar1 - lVar10) < 0) {
        lVar10 = 0;
        uVar17 = 0;
        param_1[uVar21 - lVar18] = (int)uVar4 + -1;
        lVar9 = uVar23 + 1;
        do {
          uVar4 = uVar17 + *(uint *)((longlong)puVar5 + lVar10) +
                  (ulonglong)*(uint *)((longlong)(auStackX_7fb + -0x801) + lVar10);
          *(int *)((longlong)puVar5 + lVar10) = (int)uVar4;
          uVar17 = uVar4 >> 0x20;
          lVar9 = lVar9 + -1;
          lVar10 = lVar10 + -4;
        } while (lVar9 != 0);
        *puVar19 = *puVar19 + (int)(uVar4 >> 0x20);
      }
      puVar5 = puVar5 + 1;
      bVar2 = lVar18 != 0;
      lVar18 = lVar18 + -1;
    } while (bVar2);
  }
  return param_1;
}

