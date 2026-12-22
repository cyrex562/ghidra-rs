
/* WARNING: Removing unreachable block (ram,0x002408bc) */
/* WARNING: Removing unreachable block (ram,0x00240654) */
/* WARNING: Removing unreachable block (ram,0x00240684) */

uint * __modei4(uint *param_1,uint *param_2,uint *param_3,ulonglong param_4)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte bVar4;
  uint *puVar5;
  longlong lVar6;
  uint *puVar7;
  longlong lVar8;
  ulonglong uVar9;
  uint uVar10;
  char cVar12;
  int iVar11;
  byte bVar13;
  uint *puVar14;
  ulonglong uVar15;
  longlong lVar16;
  uint uVar17;
  uint *puVar18;
  uint *puVar19;
  uint uVar20;
  ulonglong uVar21;
  int iVar22;
  uint uVar23;
  longlong lVar24;
  uint local_res7f7 [171];
  
  if (param_4 == 0) {
    uVar3 = 1;
  }
  else {
    cVar12 = '\x10';
    if ((int)((param_4 + 7 & 0x1fff8) >> 3) != 1) {
      cVar12 = '\0';
      __clzdi2();
    }
    uVar2 = 1L << (0x10U - cVar12 & 0x1f) & 0xffffffff0001ffff;
    uVar3 = 0x10;
    if ((uint)uVar2 < 0x10) {
      uVar3 = uVar2;
    }
  }
  uVar2 = (((param_4 & 0xfff8) >> 3) + (ulonglong)((param_4 & 7) != 0) + uVar3) - 1 & -uVar3;
  uVar20 = *param_2;
  uVar23 = *param_3;
  uVar3 = uVar2 & 0xffff;
  uVar21 = uVar3 >> 2;
  if ((0x7fffffff < uVar20) && ((uVar2 & 0xffff) != 0)) {
    uVar10 = 1;
    uVar9 = 1;
    if (1 < uVar21) {
      uVar9 = uVar21;
    }
    puVar5 = param_2 + uVar21;
    do {
      puVar5 = puVar5 + -1;
      uVar17 = (*puVar5 ^ 0xffffffff) + uVar10;
      uVar10 = (uint)(uVar17 < (*puVar5 ^ 0xffffffff));
      *puVar5 = uVar17;
      uVar9 = uVar9 - 1;
    } while (uVar9 != 0);
  }
  if ((uVar23 < 0x80000000) || ((uVar2 & 0xffff) == 0)) {
    if ((uVar2 & 0xffff) == 0) goto LAB_002407e0;
  }
  else {
    uVar23 = 1;
    uVar2 = 1;
    if (1 < uVar21) {
      uVar2 = uVar21;
    }
    puVar5 = param_3 + uVar21;
    do {
      puVar5 = puVar5 + -1;
      uVar10 = (*puVar5 ^ 0xffffffff) + uVar23;
      uVar23 = (uint)(uVar10 < (*puVar5 ^ 0xffffffff));
      *puVar5 = uVar10;
      uVar2 = uVar2 - 1;
    } while (uVar2 != 0);
  }
  uVar2 = uVar3;
  puVar5 = param_1;
  do {
    *puVar5 = 0;
    uVar2 = uVar2 - 4;
    puVar5 = puVar5 + 1;
  } while (uVar2 != 0);
LAB_002407e0:
  uVar23 = *param_2;
  uVar2 = uVar21 - 1;
  uVar9 = uVar2;
  if (uVar23 == 0) {
    puVar5 = param_2;
    do {
      puVar5 = puVar5 + 1;
      if (uVar9 == 0) goto LAB_0024085c;
      uVar23 = *puVar5;
      uVar9 = uVar9 - 1;
    } while (uVar23 == 0);
  }
  lVar24 = 0;
  if (*param_3 == 0) {
    lVar24 = 0;
    puVar5 = param_3;
    do {
      puVar5 = puVar5 + 1;
      lVar24 = lVar24 + 1;
    } while (*puVar5 == 0);
    uVar2 = uVar2 - lVar24;
  }
  if (uVar9 < uVar2) {
    if (uVar3 != 0) {
      uVar2 = 0;
      do {
        *(undefined1 *)((longlong)param_1 + uVar2) = *(undefined1 *)((longlong)param_2 + uVar2);
        uVar2 = uVar2 + 1;
      } while (uVar2 < uVar3);
    }
LAB_0024085c:
    if (-1 < (int)uVar20) {
      return param_1;
    }
  }
  else {
    iVar11 = 0;
    __clzdi2();
    iVar22 = (0x20 - iVar11) * 0x4000000;
    uVar10 = iVar22 >> 0x1a;
    bVar13 = (byte)iVar11;
    bVar4 = (byte)(iVar22 >> 0x1a);
    if (uVar2 != 0) {
      puVar5 = local_res7f7 + (-0x800 - uVar2);
      param_3 = param_3 + (uVar21 - uVar2);
      uVar3 = uVar2;
      do {
        uVar3 = uVar3 - 1;
        uVar17 = 0;
        if (uVar10 < 0x80000000) {
          uVar17 = *param_3 >> (bVar4 & 0x1f);
        }
        *puVar5 = uVar17 | param_3[-1] << (bVar13 & 0x1f);
        puVar5 = puVar5 + 1;
        param_3 = param_3 + 1;
      } while (uVar3 != 0);
    }
    uVar17 = 0;
    if (uVar10 < 0x80000000) {
      uVar17 = uVar23 >> (bVar4 & 0x1f);
    }
    local_res7f7[-uVar9] = uVar17;
    if (uVar9 != 0) {
      puVar5 = local_res7f7 + (1 - uVar9);
      param_2 = param_2 + (uVar21 - uVar9);
      uVar3 = uVar9;
      do {
        uVar3 = uVar3 - 1;
        uVar23 = 0;
        if (uVar10 < 0x80000000) {
          uVar23 = *param_2 >> (bVar4 & 0x1f);
        }
        *puVar5 = uVar23 | param_2[-1] << (bVar13 & 0x1f);
        puVar5 = puVar5 + 1;
        param_2 = param_2 + 1;
      } while (uVar3 != 0);
    }
    puVar5 = local_res7f7 + 1;
    uVar3 = (ulonglong)local_res7f7[-0x800 - uVar2];
    puVar19 = puVar5 + (uVar2 - uVar9);
    lVar8 = uVar9 - uVar2;
    do {
      lVar6 = lVar8 + uVar2;
      uVar9 = CONCAT44(local_res7f7[-lVar6],local_res7f7[1 - lVar6]) / uVar3;
      uVar15 = CONCAT44(local_res7f7[-lVar6],local_res7f7[1 - lVar6]) - uVar9 * uVar3;
      if (uVar2 == 0) {
        do {
          if (uVar9 < 0x100000000) break;
          uVar15 = uVar15 + uVar3;
          uVar9 = uVar9 - 1;
        } while (uVar15 < 0x100000000);
      }
      else {
        do {
          if ((uVar9 < 0x100000000) &&
             (uVar9 * local_res7f7[-uVar2 + -0x7ff] <=
              (uVar15 << 0x20 | (ulonglong)local_res7f7[2 - lVar6]))) break;
          uVar15 = uVar15 + uVar3;
          uVar9 = uVar9 - 1;
        } while (uVar15 < 0x100000000);
      }
      lVar16 = 0;
      puVar14 = local_res7f7 + -lVar6;
      uVar15 = 0xffffffffffffffff;
      puVar7 = local_res7f7 + -0x800;
      puVar18 = puVar19;
      do {
        uVar23 = *puVar7;
        lVar6 = (ulonglong)*puVar18 - (lVar16 + (uVar9 * uVar23 & 0xffffffff));
        *puVar18 = (uint)lVar6;
        lVar16 = (uVar9 * uVar23 >> 0x20) - (lVar6 >> 0x20);
        uVar15 = uVar15 + 1;
        puVar18 = puVar18 + -1;
        puVar7 = puVar7 + -1;
      } while (uVar2 != uVar15);
      uVar23 = *puVar14;
      *puVar14 = (uint)((ulonglong)uVar23 - lVar16);
      if (0x7fffffffffffffff < (ulonglong)uVar23 - lVar16) {
        lVar16 = 0;
        uVar9 = 0;
        lVar6 = uVar2 + 1;
        do {
          uVar15 = uVar9 + *(uint *)((longlong)puVar19 + lVar16) +
                   (ulonglong)*(uint *)((longlong)(local_res7f7 + -0x800) + lVar16);
          *(int *)((longlong)puVar19 + lVar16) = (int)uVar15;
          uVar9 = uVar15 >> 0x20;
          lVar6 = lVar6 + -1;
          lVar16 = lVar16 + -4;
        } while (lVar6 != 0);
        *puVar14 = *puVar14 + (int)(uVar15 >> 0x20);
      }
      puVar19 = puVar19 + 1;
      bVar1 = lVar8 != 0;
      lVar8 = lVar8 + -1;
    } while (bVar1);
    lVar8 = uVar2 + 1;
    puVar19 = param_1 + uVar21;
    do {
      puVar19 = puVar19 + -1;
      uVar23 = *puVar5;
      puVar7 = puVar5 + -1;
      puVar5 = puVar5 + -1;
      uVar17 = 0;
      if (uVar10 < 0x80000000) {
        uVar17 = *puVar7 << (bVar4 & 0x1f);
      }
      *puVar19 = uVar17 | uVar23 >> (bVar13 & 0x1f);
      lVar8 = lVar8 + -1;
    } while (lVar8 != 0);
    param_1[lVar24] = local_res7f7[-uVar2 + 1] >> (bVar13 & 0x1f);
    if (uVar20 < 0x80000000) {
      return param_1;
    }
  }
  uVar20 = 1;
  uVar3 = 1;
  if (1 < uVar21) {
    uVar3 = uVar21;
  }
  param_1 = param_1 + (uVar21 - 1);
  do {
    uVar23 = (*param_1 ^ 0xffffffff) + uVar20;
    uVar20 = (uint)(uVar23 < (*param_1 ^ 0xffffffff));
    *param_1 = uVar23;
    uVar3 = uVar3 - 1;
    param_1 = param_1 + -1;
  } while (uVar3 != 0);
  return param_1;
}

