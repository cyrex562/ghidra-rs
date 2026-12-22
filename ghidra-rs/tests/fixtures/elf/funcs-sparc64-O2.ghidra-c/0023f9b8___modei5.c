
/* WARNING: Removing unreachable block (ram,0x0023fc50) */
/* WARNING: Removing unreachable block (ram,0x0023f9c0) */
/* WARNING: Removing unreachable block (ram,0x0023f9f0) */

uint * __modei5(uint *param_1,uint *param_2,int *param_3,uint *param_4,ulonglong param_5)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte bVar4;
  int *piVar5;
  uint *puVar6;
  longlong lVar7;
  uint *puVar8;
  longlong lVar9;
  ulonglong uVar10;
  uint *puVar11;
  char cVar13;
  int iVar12;
  byte bVar14;
  uint uVar15;
  uint *puVar16;
  ulonglong uVar17;
  longlong lVar18;
  uint uVar20;
  uint *puVar19;
  uint uVar21;
  longlong lVar22;
  ulonglong uVar23;
  uint uVar24;
  int iVar25;
  uint local_res7f7 [171];
  
  if (param_5 == 0) {
    uVar3 = 1;
  }
  else {
    cVar13 = '\x10';
    if ((int)((param_5 + 7 & 0x1fff8) >> 3) != 1) {
      cVar13 = '\0';
      __clzdi2();
    }
    uVar2 = 1L << (0x10U - cVar13 & 0x1f) & 0xffffffff0001ffff;
    uVar3 = 0x10;
    if ((uint)uVar2 < 0x10) {
      uVar3 = uVar2;
    }
  }
  uVar2 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar3) - 1 & -uVar3;
  uVar21 = *param_2;
  iVar12 = *param_3;
  uVar3 = uVar2 & 0xffff;
  uVar23 = uVar3 >> 2;
  if ((0x7fffffff < uVar21) && ((uVar2 & 0xffff) != 0)) {
    uVar24 = 1;
    uVar10 = 1;
    if (1 < uVar23) {
      uVar10 = uVar23;
    }
    puVar6 = param_4 + (uVar23 - 1);
    puVar11 = param_2 + (uVar23 - 1);
    do {
      uVar20 = (*puVar11 ^ 0xffffffff) + uVar24;
      uVar24 = (uint)(uVar20 < (*puVar11 ^ 0xffffffff));
      *puVar6 = uVar20;
      uVar10 = uVar10 - 1;
      puVar6 = puVar6 + -1;
      puVar11 = puVar11 + -1;
    } while (uVar10 != 0);
  }
  if (iVar12 < 0) {
    piVar5 = (int *)((longlong)param_4 + uVar3);
    if ((uVar2 & 0xffff) == 0) {
      if ((int)uVar21 < 0) {
        param_2 = param_4;
      }
      param_3 = piVar5;
      goto LAB_0023fb74;
    }
    uVar24 = 1;
    uVar2 = 1;
    if (1 < uVar23) {
      uVar2 = uVar23;
    }
    lVar22 = uVar23 * 4 + uVar3;
    puVar6 = (uint *)(param_3 + uVar23);
    do {
      puVar6 = puVar6 + -1;
      lVar22 = lVar22 + -4;
      uVar20 = (*puVar6 ^ 0xffffffff) + uVar24;
      uVar24 = (uint)(uVar20 < (*puVar6 ^ 0xffffffff));
      *(uint *)((longlong)param_4 + lVar22) = uVar20;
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
    piVar5 = param_3;
    if ((uVar2 & 0xffff) == 0) goto LAB_0023fb74;
  }
  uVar2 = uVar3;
  puVar6 = param_1;
  do {
    *puVar6 = 0;
    uVar2 = uVar2 - 4;
    puVar6 = puVar6 + 1;
    param_3 = piVar5;
  } while (uVar2 != 0);
LAB_0023fb74:
  uVar24 = *param_2;
  uVar2 = uVar23 - 1;
  uVar10 = uVar2;
  if (uVar24 == 0) {
    puVar6 = param_2;
    do {
      puVar6 = puVar6 + 1;
      if (uVar10 == 0) goto LAB_0023fbf0;
      uVar24 = *puVar6;
      uVar10 = uVar10 - 1;
    } while (uVar24 == 0);
  }
  lVar22 = 0;
  if (*param_3 == 0) {
    lVar22 = 0;
    piVar5 = param_3;
    do {
      piVar5 = piVar5 + 1;
      lVar22 = lVar22 + 1;
    } while (*piVar5 == 0);
    uVar2 = uVar2 - lVar22;
  }
  if (uVar10 < uVar2) {
    if (uVar3 != 0) {
      uVar2 = 0;
      do {
        *(undefined1 *)((longlong)param_1 + uVar2) = *(undefined1 *)((longlong)param_2 + uVar2);
        uVar2 = uVar2 + 1;
      } while (uVar2 < uVar3);
    }
LAB_0023fbf0:
    if (-1 < (int)uVar21) {
      return param_1;
    }
  }
  else {
    iVar12 = 0;
    __clzdi2();
    iVar25 = (0x20 - iVar12) * 0x4000000;
    uVar20 = iVar25 >> 0x1a;
    bVar14 = (byte)iVar12;
    bVar4 = (byte)(iVar25 >> 0x1a);
    if (uVar2 != 0) {
      puVar11 = local_res7f7 + (-0x800 - uVar2);
      puVar6 = (uint *)(param_3 + (uVar23 - uVar2));
      uVar3 = uVar2;
      do {
        uVar3 = uVar3 - 1;
        uVar15 = 0;
        if (uVar20 < 0x80000000) {
          uVar15 = *puVar6 >> (bVar4 & 0x1f);
        }
        *puVar11 = uVar15 | puVar6[-1] << (bVar14 & 0x1f);
        puVar11 = puVar11 + 1;
        puVar6 = puVar6 + 1;
      } while (uVar3 != 0);
    }
    uVar15 = 0;
    if (uVar20 < 0x80000000) {
      uVar15 = uVar24 >> (bVar4 & 0x1f);
    }
    local_res7f7[-uVar10] = uVar15;
    if (uVar10 != 0) {
      puVar6 = local_res7f7 + (1 - uVar10);
      param_2 = param_2 + (uVar23 - uVar10);
      uVar3 = uVar10;
      do {
        uVar3 = uVar3 - 1;
        uVar24 = 0;
        if (uVar20 < 0x80000000) {
          uVar24 = *param_2 >> (bVar4 & 0x1f);
        }
        *puVar6 = uVar24 | param_2[-1] << (bVar14 & 0x1f);
        puVar6 = puVar6 + 1;
        param_2 = param_2 + 1;
      } while (uVar3 != 0);
    }
    puVar6 = local_res7f7 + 1;
    uVar3 = (ulonglong)local_res7f7[-0x800 - uVar2];
    puVar11 = puVar6 + (uVar2 - uVar10);
    lVar9 = uVar10 - uVar2;
    do {
      lVar7 = lVar9 + uVar2;
      uVar10 = CONCAT44(local_res7f7[-lVar7],local_res7f7[1 - lVar7]) / uVar3;
      uVar17 = CONCAT44(local_res7f7[-lVar7],local_res7f7[1 - lVar7]) - uVar10 * uVar3;
      if (uVar2 == 0) {
        do {
          if (uVar10 < 0x100000000) break;
          uVar17 = uVar17 + uVar3;
          uVar10 = uVar10 - 1;
        } while (uVar17 < 0x100000000);
      }
      else {
        do {
          if ((uVar10 < 0x100000000) &&
             (uVar10 * local_res7f7[-uVar2 + -0x7ff] <=
              (uVar17 << 0x20 | (ulonglong)local_res7f7[2 - lVar7]))) break;
          uVar17 = uVar17 + uVar3;
          uVar10 = uVar10 - 1;
        } while (uVar17 < 0x100000000);
      }
      lVar18 = 0;
      puVar16 = local_res7f7 + -lVar7;
      uVar17 = 0xffffffffffffffff;
      puVar8 = local_res7f7 + -0x800;
      puVar19 = puVar11;
      do {
        uVar24 = *puVar8;
        lVar7 = (ulonglong)*puVar19 - (lVar18 + (uVar10 * uVar24 & 0xffffffff));
        *puVar19 = (uint)lVar7;
        lVar18 = (uVar10 * uVar24 >> 0x20) - (lVar7 >> 0x20);
        uVar17 = uVar17 + 1;
        puVar19 = puVar19 + -1;
        puVar8 = puVar8 + -1;
      } while (uVar2 != uVar17);
      uVar24 = *puVar16;
      *puVar16 = (uint)((ulonglong)uVar24 - lVar18);
      if (0x7fffffffffffffff < (ulonglong)uVar24 - lVar18) {
        lVar18 = 0;
        uVar10 = 0;
        lVar7 = uVar2 + 1;
        do {
          uVar17 = uVar10 + *(uint *)((longlong)puVar11 + lVar18) +
                   (ulonglong)*(uint *)((longlong)(local_res7f7 + -0x800) + lVar18);
          *(int *)((longlong)puVar11 + lVar18) = (int)uVar17;
          uVar10 = uVar17 >> 0x20;
          lVar7 = lVar7 + -1;
          lVar18 = lVar18 + -4;
        } while (lVar7 != 0);
        *puVar16 = *puVar16 + (int)(uVar17 >> 0x20);
      }
      puVar11 = puVar11 + 1;
      bVar1 = lVar9 != 0;
      lVar9 = lVar9 + -1;
    } while (bVar1);
    lVar9 = uVar2 + 1;
    puVar11 = param_1 + uVar23;
    do {
      puVar11 = puVar11 + -1;
      uVar24 = *puVar6;
      puVar8 = puVar6 + -1;
      puVar6 = puVar6 + -1;
      uVar15 = 0;
      if (uVar20 < 0x80000000) {
        uVar15 = *puVar8 << (bVar4 & 0x1f);
      }
      *puVar11 = uVar15 | uVar24 >> (bVar14 & 0x1f);
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
    param_1[lVar22] = local_res7f7[-uVar2 + 1] >> (bVar14 & 0x1f);
    if (uVar21 < 0x80000000) {
      return param_1;
    }
  }
  uVar21 = 1;
  uVar3 = 1;
  if (1 < uVar23) {
    uVar3 = uVar23;
  }
  param_1 = param_1 + (uVar23 - 1);
  do {
    uVar24 = (*param_1 ^ 0xffffffff) + uVar21;
    uVar21 = (uint)(uVar24 < (*param_1 ^ 0xffffffff));
    *param_1 = uVar24;
    uVar3 = uVar3 - 1;
    param_1 = param_1 + -1;
  } while (uVar3 != 0);
  return param_1;
}

