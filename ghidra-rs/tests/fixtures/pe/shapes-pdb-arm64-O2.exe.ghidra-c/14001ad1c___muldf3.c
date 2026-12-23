
double __muldf3(double param_1,double param_2)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong uVar10;
  double dVar11;
  ulonglong uVar12;
  double dVar13;
  ulonglong uVar14;
  
  uVar4 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  uVar5 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
  uVar7 = (ulonglong)param_2 & 0xfffffffffffff;
  dVar3 = (double)(((ulonglong)param_2 ^ (ulonglong)param_1) & 0x8000000000000000);
  uVar6 = (ulonglong)param_1 & 0xfffffffffffff;
  if ((uVar4 - 0x7ff < 0xfffff802) || (uVar5 - 0x7ff < 0xfffff802)) {
    dVar13 = ABS(param_1);
    if (0x7ff0000000000000 < (ulonglong)dVar13) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    dVar11 = ABS(param_2);
    if (0x7ff0000000000000 < (ulonglong)dVar11) {
      return (double)((ulonglong)param_2 | 0x8000000000000);
    }
    dVar2 = dVar11;
    if ((dVar13 == INFINITY) || (dVar2 = dVar13, dVar11 == INFINITY)) {
      if (dVar2 == 0.0) {
        return NAN;
      }
      goto LAB_14001add4;
    }
    if (dVar13 == 0.0) {
      return dVar3;
    }
    if (dVar11 == 0.0) {
      return dVar3;
    }
    if ((ulonglong)dVar13 >> 0x34 == 0) {
      uVar1 = (int)LZCOUNT(uVar6) + 0x75;
      uVar6 = uVar6 << ((ulonglong)uVar1 & 0x3f);
      iVar9 = 1 - (uVar1 & 0x7f);
    }
    else {
      iVar9 = 0;
    }
    if ((ulonglong)dVar11 >> 0x34 == 0) {
      uVar1 = (int)LZCOUNT(uVar7) + 0x75;
      uVar7 = uVar7 << ((ulonglong)uVar1 & 0x3f);
      iVar9 = (iVar9 - (uVar1 & 0x7f)) + 1;
    }
  }
  else {
    iVar9 = 0;
  }
  uVar12 = uVar6 >> 0x20 | 0x100000;
  uVar10 = (uVar7 << 0xb & 0xffffffff) * (uVar6 & 0xffffffff);
  uVar14 = uVar12 * (uVar7 << 0xb & 0xffffffff);
  uVar8 = uVar7 >> 0x15 & 0xffffffff | 0x80000000;
  uVar7 = uVar8 * (uVar6 & 0xffffffff);
  uVar6 = (uVar10 >> 0x20) + (uVar7 & 0xffffffff) + (uVar14 & 0xffffffff);
  uVar7 = (uVar14 >> 0x20) + uVar8 * uVar12 + (uVar7 >> 0x20) + (uVar6 >> 0x20);
  uVar8 = uVar7 & 0x10000000000000;
  iVar9 = uVar4 + uVar5 + iVar9 + (uint)(uVar8 >> 0x34);
  uVar4 = iVar9 - 0x3ff;
  uVar12 = (uVar6 & 0xffffffff) >> 0x1f | uVar7 * 2;
  if (uVar8 != 0) {
    uVar12 = uVar7;
  }
  if ((int)uVar4 < 0x7ff) {
    uVar6 = (uVar10 & 0xffffffff | uVar6 << 0x20) << (uVar8 >> 0x34 ^ 1);
    uVar7 = (ulonglong)(iVar9 - 0x400);
    if ((int)uVar4 < 1) {
      uVar4 = 1 - uVar4;
      if (0x3f < uVar4) {
        return dVar3;
      }
      uVar8 = uVar12 >> ((ulonglong)uVar4 & 0x3f);
      uVar6 = uVar12 << (uVar7 & 0x3f) | uVar6 >> ((ulonglong)uVar4 & 0x3f) |
              (ulonglong)(uVar6 << (uVar7 & 0x3f) != 0);
    }
    else {
      uVar8 = uVar12 & 0xfffffffffffff | (ulonglong)uVar4 << 0x34;
    }
    if (0x8000000000000000 < uVar6) {
      uVar8 = uVar8 + 1;
    }
    uVar7 = uVar8 & 1;
    if (uVar6 != 0x8000000000000000) {
      uVar7 = 0;
    }
    return (double)(uVar7 + uVar8 | (ulonglong)dVar3);
  }
LAB_14001add4:
  return (double)((ulonglong)dVar3 | 0x7ff0000000000000);
}

