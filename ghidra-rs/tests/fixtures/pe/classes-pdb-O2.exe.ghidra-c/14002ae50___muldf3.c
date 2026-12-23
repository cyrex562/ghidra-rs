
double __cdecl __muldf3(double param_1,double param_2)

{
  double dVar1;
  longlong lVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  double dVar8;
  ulonglong uVar9;
  int iVar10;
  double dVar11;
  uint uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  double dVar17;
  
  uVar5 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  uVar12 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
  dVar11 = (double)(((ulonglong)param_2 ^ (ulonglong)param_1) & 0x8000000000000000);
  uVar13 = (ulonglong)param_1 & 0xfffffffffffff;
  uVar9 = (ulonglong)param_2 & 0xfffffffffffff;
  if ((uVar5 - 0x7ff < 0xfffff802) || (iVar10 = 0, uVar12 - 0x7ff < 0xfffff802)) {
    dVar17 = ABS(param_1);
    if (0x7ff0000000000000 < (ulonglong)dVar17) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    dVar8 = ABS(param_2);
    if (0x7ff0000000000000 < (ulonglong)dVar8) {
      return (double)((ulonglong)param_2 | 0x8000000000000);
    }
    dVar1 = dVar8;
    if ((dVar17 == INFINITY) || (dVar1 = dVar17, dVar8 == INFINITY)) {
      if (dVar1 == 0.0) {
        return NAN;
      }
      return (double)((ulonglong)dVar11 | 0x7ff0000000000000);
    }
    if (dVar17 == 0.0) {
      return dVar11;
    }
    if (dVar8 == 0.0) {
      return dVar11;
    }
    iVar10 = 0;
    if ((ulonglong)dVar17 < 0x10000000000000) {
      lVar2 = 0x3f;
      if (uVar13 != 0) {
        for (; uVar13 >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      bVar3 = ((byte)lVar2 ^ 0x3f) + 0x75;
      uVar13 = uVar13 << (bVar3 & 0x3f);
      iVar10 = 1 - (bVar3 & 0x7f);
    }
    if ((ulonglong)dVar8 < 0x10000000000000) {
      lVar2 = 0x3f;
      if (uVar9 != 0) {
        for (; uVar9 >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      bVar3 = ((byte)lVar2 ^ 0x3f) + 0x75;
      uVar9 = uVar9 << (bVar3 & 0x3f);
      iVar10 = (iVar10 - (bVar3 & 0x7f)) + 1;
    }
  }
  lVar2 = (uVar9 & 0x1fffff) * 0x800;
  uVar16 = lVar2 * (uVar13 & 0xffffffff);
  uVar6 = (uVar9 & 0x1fffffffffffff) >> 0x15 | 0x80000000;
  uVar15 = (uVar13 & 0xffffffff) * uVar6;
  uVar14 = uVar13 >> 0x20 | 0x100000;
  uVar13 = lVar2 * uVar14;
  uVar7 = (uVar13 & 0xffffffff) + (uVar16 >> 0x20) + (uVar15 & 0xffffffff);
  uVar9 = uVar16 & 0xffffffff | uVar7 << 0x20;
  uVar13 = (uVar7 >> 0x20) + (uVar13 >> 0x20) + uVar14 * uVar6 + (uVar15 >> 0x20);
  iVar10 = uVar5 + uVar12 + iVar10;
  uVar5 = iVar10 - 0x3ff;
  if ((uVar13 & 0x10000000000000) == 0) {
    uVar13 = uVar13 * 2 | (uVar7 & 0xffffffff) >> 0x1f;
    uVar9 = uVar9 * 2;
  }
  else {
    uVar5 = iVar10 - 0x3fe;
  }
  if (0x7fe < (int)uVar5) {
    return (double)((ulonglong)dVar11 | 0x7ff0000000000000);
  }
  if ((int)uVar5 < 1) {
    if (0x3f < 1 - uVar5) {
      return dVar11;
    }
    bVar4 = (char)uVar5 - 1;
    bVar3 = (byte)(1 - uVar5);
    uVar6 = uVar13 >> (bVar3 & 0x3f);
    uVar9 = (ulonglong)(uVar9 << (bVar4 & 0x3f) != 0) |
            uVar9 >> (bVar3 & 0x3f) | uVar13 << (bVar4 & 0x3f);
  }
  else {
    uVar6 = (ulonglong)uVar5 << 0x34 | uVar13 & 0xfffffffffffff;
  }
  lVar2 = (0x8000000000000000 < uVar9) + uVar6;
  return (double)((ulonglong)((uint)lVar2 & (uint)(uVar9 == 0x8000000000000000)) + lVar2 |
                 (ulonglong)dVar11);
}

