
/* WARNING: Removing unreachable block (ram,0x0023e678) */
/* WARNING: Removing unreachable block (ram,0x0023e4fc) */
/* WARNING: Removing unreachable block (ram,0x0023e52c) */

undefined4 *
__umodei5(undefined4 *param_1,uint *param_2,int *param_3,undefined8 param_4,ulonglong param_5)

{
  bool bVar1;
  uint uVar2;
  ulonglong uVar3;
  uint *puVar4;
  uint uVar5;
  uint *puVar6;
  char cVar8;
  int iVar7;
  byte bVar9;
  uint uVar10;
  uint *puVar11;
  ulonglong uVar12;
  uint *puVar13;
  longlong lVar14;
  uint *puVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  longlong lVar18;
  longlong lVar19;
  ulonglong uVar20;
  int iVar21;
  byte bVar22;
  undefined4 *puVar23;
  int *piVar24;
  longlong lVar25;
  uint local_res7f7 [171];
  
  if (param_5 == 0) {
    uVar17 = 1;
  }
  else {
    cVar8 = '\x10';
    if ((int)((param_5 + 7 & 0x1fff8) >> 3) != 1) {
      cVar8 = '\0';
      __clzdi2();
    }
    uVar3 = 1L << (0x10U - cVar8 & 0x1f) & 0xffffffff0001ffff;
    uVar17 = 0x10;
    if ((uint)uVar3 < 0x10) {
      uVar17 = uVar3;
    }
  }
  uVar3 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar17) - 1 & -uVar17;
  uVar20 = uVar3 & 0xffff;
  uVar17 = uVar20 >> 2;
  if ((uVar3 & 0xffff) != 0) {
    uVar3 = uVar20;
    puVar23 = param_1;
    do {
      *puVar23 = 0;
      uVar3 = uVar3 - 4;
      puVar23 = puVar23 + 1;
    } while (uVar3 != 0);
  }
  uVar10 = *param_2;
  uVar3 = uVar17 - 1;
  uVar16 = uVar3;
  if (uVar10 == 0) {
    puVar4 = param_2;
    do {
      puVar4 = puVar4 + 1;
      if (uVar16 == 0) {
        return param_1;
      }
      uVar10 = *puVar4;
      uVar16 = uVar16 - 1;
    } while (uVar10 == 0);
  }
  lVar19 = 0;
  if (*param_3 == 0) {
    lVar19 = 0;
    piVar24 = param_3;
    do {
      piVar24 = piVar24 + 1;
      lVar19 = lVar19 + 1;
    } while (*piVar24 == 0);
    uVar3 = uVar3 - lVar19;
  }
  if (uVar16 < uVar3) {
    if (uVar20 != 0) {
      uVar17 = 0;
      do {
        *(undefined1 *)((longlong)param_1 + uVar17) = *(undefined1 *)((longlong)param_2 + uVar17);
        uVar17 = uVar17 + 1;
      } while (uVar17 < uVar20);
    }
    return param_1;
  }
  iVar7 = 0;
  __clzdi2();
  iVar21 = (0x20 - iVar7) * 0x4000000;
  uVar2 = iVar21 >> 0x1a;
  bVar22 = (byte)(iVar21 >> 0x1a);
  bVar9 = (byte)iVar7;
  if (uVar3 != 0) {
    puVar4 = local_res7f7 + (-0x800 - uVar3);
    if ((int)uVar2 < 0) {
      param_3 = param_3 + ((uVar17 - 1) - uVar3);
      uVar20 = uVar3;
      do {
        uVar20 = uVar20 - 1;
        *puVar4 = *param_3 << (bVar9 & 0x1f);
        puVar4 = puVar4 + 1;
        param_3 = param_3 + 1;
      } while (uVar20 != 0);
    }
    else {
      puVar6 = (uint *)(param_3 + (uVar17 - uVar3));
      uVar20 = uVar3;
      do {
        uVar20 = uVar20 - 1;
        *puVar4 = *puVar6 >> (bVar22 & 0x1f) | puVar6[-1] << (bVar9 & 0x1f);
        puVar4 = puVar4 + 1;
        puVar6 = puVar6 + 1;
      } while (uVar20 != 0);
    }
  }
  uVar5 = 0;
  if (uVar2 < 0x80000000) {
    uVar5 = uVar10 >> (bVar22 & 0x1f);
  }
  local_res7f7[-uVar16] = uVar5;
  if (uVar16 != 0) {
    puVar4 = local_res7f7 + (1 - uVar16);
    param_2 = param_2 + (uVar17 - uVar16);
    uVar20 = uVar16;
    do {
      uVar20 = uVar20 - 1;
      uVar10 = 0;
      if (uVar2 < 0x80000000) {
        uVar10 = *param_2 >> (bVar22 & 0x1f);
      }
      *puVar4 = uVar10 | param_2[-1] << (bVar9 & 0x1f);
      puVar4 = puVar4 + 1;
      param_2 = param_2 + 1;
    } while (uVar20 != 0);
  }
  puVar4 = local_res7f7 + 1;
  uVar20 = (ulonglong)local_res7f7[-0x800 - uVar3];
  puVar6 = puVar4 + (uVar3 - uVar16);
  lVar25 = uVar16 - uVar3;
  do {
    lVar18 = lVar25 + uVar3;
    uVar16 = CONCAT44(local_res7f7[-lVar18],local_res7f7[1 - lVar18]) / uVar20;
    uVar12 = CONCAT44(local_res7f7[-lVar18],local_res7f7[1 - lVar18]) - uVar16 * uVar20;
    if (uVar3 == 0) {
      do {
        if (uVar16 < 0x100000000) break;
        uVar12 = uVar12 + uVar20;
        uVar16 = uVar16 - 1;
      } while (uVar12 < 0x100000000);
    }
    else {
      do {
        if ((uVar16 < 0x100000000) &&
           (uVar16 * local_res7f7[-uVar3 + -0x7ff] <=
            (uVar12 << 0x20 | (ulonglong)local_res7f7[2 - lVar18]))) break;
        uVar12 = uVar12 + uVar20;
        uVar16 = uVar16 - 1;
      } while (uVar12 < 0x100000000);
    }
    lVar14 = 0;
    puVar11 = local_res7f7 + -lVar18;
    uVar12 = 0xffffffffffffffff;
    puVar13 = local_res7f7 + -0x800;
    puVar15 = puVar6;
    do {
      uVar10 = *puVar13;
      lVar18 = (ulonglong)*puVar15 - (lVar14 + (uVar16 * uVar10 & 0xffffffff));
      *puVar15 = (uint)lVar18;
      lVar14 = (uVar16 * uVar10 >> 0x20) - (lVar18 >> 0x20);
      uVar12 = uVar12 + 1;
      puVar15 = puVar15 + -1;
      puVar13 = puVar13 + -1;
    } while (uVar3 != uVar12);
    uVar10 = *puVar11;
    *puVar11 = (uint)((ulonglong)uVar10 - lVar14);
    if (0x7fffffffffffffff < (ulonglong)uVar10 - lVar14) {
      lVar14 = 0;
      uVar16 = 0;
      lVar18 = uVar3 + 1;
      do {
        uVar12 = uVar16 + *(uint *)((longlong)puVar6 + lVar14) +
                 (ulonglong)*(uint *)((longlong)(local_res7f7 + -0x800) + lVar14);
        *(int *)((longlong)puVar6 + lVar14) = (int)uVar12;
        uVar16 = uVar12 >> 0x20;
        lVar18 = lVar18 + -1;
        lVar14 = lVar14 + -4;
      } while (lVar18 != 0);
      *puVar11 = *puVar11 + (int)(uVar12 >> 0x20);
    }
    puVar6 = puVar6 + 1;
    bVar1 = lVar25 == 0;
    lVar25 = lVar25 + -1;
    if (bVar1) {
      lVar25 = uVar3 + 1;
      puVar6 = param_1 + uVar17;
      do {
        puVar6 = puVar6 + -1;
        uVar10 = *puVar4;
        puVar13 = puVar4 + -1;
        puVar4 = puVar4 + -1;
        uVar5 = 0;
        if (uVar2 < 0x80000000) {
          uVar5 = *puVar13 << (bVar22 & 0x1f);
        }
        *puVar6 = uVar5 | uVar10 >> (bVar9 & 0x1f);
        lVar25 = lVar25 + -1;
      } while (lVar25 != 0);
      uVar10 = local_res7f7[-uVar3 + 1] >> (bVar9 & 0x1f);
      param_1[lVar19] = uVar10;
      return (undefined4 *)(ulonglong)uVar10;
    }
  } while( true );
}

