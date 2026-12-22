
/* WARNING: Removing unreachable block (ram,0x00279660) */
/* WARNING: Removing unreachable block (ram,0x002798bc) */
/* WARNING: Removing unreachable block (ram,0x00279538) */
/* WARNING: Removing unreachable block (ram,0x0027968c) */
/* WARNING: Removing unreachable block (ram,0x0027956c) */

byte * __fixdfei(undefined8 param_1,undefined8 param_2,double param_3,byte *param_4,
                ulonglong param_5)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  sbyte sVar5;
  uint uVar4;
  byte bVar6;
  ulonglong uVar7;
  byte *pbVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  double dVar13;
  ulonglong uVar14;
  
  uVar1 = param_5;
  if (param_5 == 0) {
    pbVar8 = param_4;
    uVar10 = 1;
  }
  else {
    lVar2 = ((param_5 + 7 & 0x1fff8) >> 3) - 1;
    pbVar8 = (byte *)0x10;
    if ((int)lVar2 != 0) {
      pbVar8 = (byte *)(lVar2 << 0x30);
      __clzdi2();
    }
    uVar11 = 1L << (0x10U - (char)pbVar8 & 0x1f) & 0xffffffff0001ffff;
    uVar10 = 0x10;
    if ((uint)uVar11 < 0x10) {
      uVar10 = uVar11;
    }
  }
  uVar11 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar10) - 1 & -uVar10;
  uVar10 = uVar11 & 0xffff;
  uVar12 = uVar10 >> 2;
  if (uVar12 < 2) {
    if (uVar12 == 0) {
      return param_4;
    }
    if (uVar12 == 1) {
      *(int *)param_4 = (int)((ulonglong)(longlong)param_3 >> 0x20);
      return param_4;
    }
  }
  else {
    if (uVar12 == 4) {
      __fixdfti(param_3);
      *(int *)param_4 = (int)((ulonglong)pbVar8 >> 0x20);
      *(int *)(param_4 + 4) = (int)pbVar8;
      *(int *)(param_4 + 8) = (int)(uVar1 >> 0x20);
      *(int *)(param_4 + 0xc) = (int)uVar1;
      return param_4;
    }
    if (uVar12 == 3) {
      __fixdfti(param_3);
      *(int *)param_4 = (int)pbVar8;
      *(int *)(param_4 + 4) = (int)(uVar1 >> 0x20);
      *(int *)(param_4 + 8) = (int)uVar1;
      return param_4;
    }
    if (uVar12 == 2) {
      *(longlong *)param_4 = (longlong)param_3;
      return param_4;
    }
  }
  uVar1 = (ulonglong)param_3 >> 0x34 & 0x7ff;
  iVar3 = (int)uVar1;
  if (iVar3 != 0x7ff) {
    if (iVar3 != 0) {
      dVar13 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
      lVar2 = uVar1 - 0x3fe;
      goto LAB_00279888;
    }
    if (((ulonglong)param_3 & 0xfffffffffffff) != 0) {
      uVar1 = (ulonglong)param_3 | ((ulonglong)param_3 & 0xffffffffffffe) >> 1;
      uVar1 = uVar1 | (uVar1 & 0xffffffffffffc) >> 2;
      uVar1 = uVar1 | (uVar1 & 0xffffffffffff0) >> 4;
      uVar1 = uVar1 | (uVar1 & 0xfffffffffff00) >> 8;
      uVar1 = uVar1 | (uVar1 & 0xfffffffff0000) >> 0x10;
      uVar1 = uVar1 | (uVar1 & 0xfffff00000000) >> 0x20;
      uVar1 = (~uVar1 & 0xfffffffffffff) - ((uVar1 ^ 0xffffffffffffffff) >> 1 & 0x5555555555555);
      uVar1 = (uVar1 & 0x3333333333333333) + (uVar1 >> 2 & 0x3333333333333333);
      uVar7 = (uVar1 + (uVar1 >> 4) & 0xf0f0f0f0f0f0f0f) * 0x101010101010101;
      bVar6 = (byte)(uVar7 >> 0x38);
      uVar1 = 0;
      if (bVar6 < 0x33) {
        uVar1 = (longlong)param_3 << (bVar6 + 1 & 0x3f) & 0xfffffffffffff;
      }
      lVar2 = -0x3fe - (uVar7 >> 0x38);
      dVar13 = (double)((ulonglong)param_3 & 0x8000000000000000 | uVar1 | 0x3fe0000000000000);
      goto LAB_00279888;
    }
  }
  lVar2 = 0;
  dVar13 = param_3;
LAB_00279888:
  lVar9 = 0x35;
  if (uVar10 * 8 == (longlong)(int)lVar2) {
    lVar9 = 0x36;
  }
  iVar3 = (int)(lVar2 - lVar9);
  uVar1 = 0;
  if (0 < iVar3) {
    uVar1 = lVar2 - lVar9;
  }
  if (0 < iVar3) {
    FUN_00243738();
    param_3 = dVar13;
  }
  uVar14 = (ulonglong)param_3;
  uVar7 = (uVar1 & 0xffffffff) >> 5;
  lVar2 = uVar12 + (uVar7 ^ 0xffffffffffffffff);
  if (lVar2 != 0) {
    lVar9 = uVar12 * 4 + uVar7 * -4 + -4;
    pbVar8 = param_4;
    do {
      *(int *)pbVar8 = (int)((longlong)uVar14 >> 0x35);
      lVar9 = lVar9 + -4;
      pbVar8 = pbVar8 + 4;
    } while (lVar9 != 0);
  }
  bVar6 = (byte)uVar1;
  *(int *)(param_4 + lVar2 * 4) = (int)(((longlong)uVar14 >> 0x35) << (bVar6 & 0x1f));
  if (uVar7 != 0) {
    lVar2 = uVar7 * -4;
    do {
      pbVar8 = param_4 + lVar2 + uVar12 * 4;
      pbVar8[0] = 0;
      pbVar8[1] = 0;
      pbVar8[2] = 0;
      pbVar8[3] = 0;
      lVar2 = lVar2 + 4;
    } while (lVar2 != 0);
  }
  if ((uVar11 & 0xffff) == 0) {
    param_4 = (byte *)0x1;
  }
  uVar11 = (uVar1 & 7) + 0x3d >> 3;
  param_4 = param_4 + (uVar10 - (((uVar1 & 0xffffffff) >> 3) + uVar11));
  pbVar8 = param_4 + uVar11;
  sVar5 = (sbyte)(uVar1 & 7);
  uVar10 = (ulonglong)pbVar8[-1] & ~(-1L << sVar5);
  uVar11 = (uVar14 & 0x3fffffffffffff) << sVar5;
  uVar4 = (uint)(uVar1 & 7);
  uVar1 = uVar11 & 0xffffffffffffff | uVar10;
  if (uVar4 < 3) {
    if (uVar4 != 2) {
      uVar1 = ((ulonglong)*param_4 & -2L << (bVar6 + 5 & 7)) << 0x30 |
              uVar11 & 0xffffffffffffff | uVar10;
    }
  }
  else {
    bVar6 = bVar6 + 6 & 7;
    *param_4 = *param_4 & (byte)(-1L << bVar6) |
               (byte)((uVar14 & 0x3fffffffffffff) >> (0x36 - bVar6 & 0x3f));
  }
  pbVar8[-7] = (byte)(uVar1 >> 0x30);
  pbVar8[-6] = (byte)(uVar1 >> 0x28);
  pbVar8[-5] = (byte)(uVar1 >> 0x20);
  pbVar8[-4] = (byte)(uVar1 >> 0x18);
  pbVar8[-3] = (byte)(uVar1 >> 0x10);
  pbVar8[-2] = (byte)(uVar1 >> 8);
  pbVar8[-1] = (byte)uVar1;
  return pbVar8;
}

