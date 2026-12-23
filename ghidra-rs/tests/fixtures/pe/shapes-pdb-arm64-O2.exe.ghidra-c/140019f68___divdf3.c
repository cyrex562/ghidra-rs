
double __divdf3(double param_1,double param_2)

{
  uint uVar1;
  longlong lVar2;
  double dVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  double dVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  int iVar11;
  int iVar12;
  double dVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  
  uVar4 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  uVar5 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
  uVar9 = (ulonglong)param_2 & 0xfffffffffffff;
  dVar3 = (double)(((ulonglong)param_2 ^ (ulonglong)param_1) & 0x8000000000000000);
  uVar6 = (ulonglong)param_1 & 0xfffffffffffff;
  if ((uVar4 - 0x7ff < 0xfffff802) || (uVar5 - 0x7ff < 0xfffff802)) {
    dVar13 = ABS(param_1);
    if (0x7ff0000000000000 < (ulonglong)dVar13) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    dVar8 = ABS(param_2);
    if (0x7ff0000000000000 < (ulonglong)dVar8) {
      return (double)((ulonglong)param_2 | 0x8000000000000);
    }
    if (dVar13 == INFINITY) {
      if (dVar8 == INFINITY) {
        return NAN;
      }
      goto LAB_14001a09c;
    }
    if (dVar8 == INFINITY) {
      return dVar3;
    }
    if (dVar13 == 0.0) {
      dVar13 = NAN;
      if (dVar8 != 0.0) {
        dVar13 = dVar3;
      }
      return dVar13;
    }
    if (dVar8 == 0.0) goto LAB_14001a09c;
    if ((ulonglong)dVar13 >> 0x34 == 0) {
      uVar1 = (int)LZCOUNT(uVar6) + 0x75;
      uVar6 = uVar6 << ((ulonglong)uVar1 & 0x3f);
      iVar12 = 1 - (uVar1 & 0x7f);
    }
    else {
      iVar12 = 0;
    }
    uVar1 = (int)LZCOUNT(uVar9) + 0x75;
    iVar11 = (uVar1 & 0x7f) + iVar12 + -1;
    uVar14 = uVar9 << ((ulonglong)uVar1 & 0x3f);
    if ((ulonglong)dVar8 >> 0x34 != 0) {
      iVar11 = iVar12;
      uVar14 = uVar9;
    }
    uVar9 = uVar14;
  }
  else {
    iVar11 = 0;
  }
  uVar7 = uVar9 | 0x10000000000000;
  uVar4 = iVar11 + (uVar4 - uVar5);
  uVar5 = 0x7504f333 - (int)(uVar7 >> 0x15);
  uVar14 = (-(((uVar9 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) * (ulonglong)uVar5 >> 0x20) &
           0xffffffff) * (ulonglong)uVar5 >> 0x1f;
  uVar14 = (uVar14 & 0xffffffff) *
           (-((uVar14 & 0xffffffff) * ((uVar9 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) >>
             0x20) & 0xffffffff) >> 0x1f;
  uVar14 = ((uVar14 & 0xffffffff) *
            (-((uVar14 & 0xffffffff) * ((uVar9 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) >>
              0x20) & 0xffffffff) >> 0x1f) + 0xffffffff;
  uVar9 = -(((uVar9 & 0x1fffff) * 0x800 * (uVar14 & 0xffffffff) >> 0x20) +
           ((uVar9 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15) * (uVar14 & 0xffffffff));
  uVar10 = (((uVar9 & 0xffffffff) * (uVar14 & 0xffffffff) >> 0x20) +
           (uVar9 >> 0x20) * (uVar14 & 0xffffffff)) - 2;
  uVar15 = uVar6 >> 0x1e & 0xffffffff | 0x400000;
  uVar14 = (uVar10 & 0xffffffff) * uVar15;
  uVar9 = (uVar10 >> 0x20) * (uVar6 << 2 & 0xffffffff);
  uVar9 = (uVar14 >> 0x20) + (uVar10 >> 0x20) * uVar15 + (uVar9 >> 0x20) +
          ((uVar9 & 0xffffffff) + ((uVar10 & 0xffffffff) * (uVar6 << 2 & 0xffffffff) >> 0x20) +
           (uVar14 & 0xffffffff) >> 0x20);
  lVar2 = (uVar6 << 0x35) - uVar9 * uVar7;
  uVar5 = uVar4 - 1;
  if (uVar9 >> 0x35 != 0) {
    lVar2 = (uVar6 << 0x34) - (uVar9 >> 1) * uVar7;
    uVar9 = uVar9 >> 1;
    uVar5 = uVar4;
  }
  if ((int)uVar5 < 0x400) {
    uVar6 = lVar2 << 1;
    if (-0x3ff < (int)uVar5) {
      uVar9 = uVar9 & 0xfffffffffffff | (ulonglong)dVar3;
      if (uVar7 <= uVar6) {
        uVar9 = uVar9 + 1;
      }
      return (double)(uVar9 + ((ulonglong)(uVar5 + 0x3ff) << 0x34));
    }
    if (uVar5 + 0x3ff == 0) {
      uVar14 = uVar9 & 0xfffffffffffff;
      if (uVar7 <= uVar6) {
        uVar14 = uVar14 + 1;
      }
      if (uVar14 == 0x10000000000000) {
        return (double)((ulonglong)dVar3 | 0x10000000000000);
      }
    }
    else if (uVar5 < 0xfffffbcd) {
      return dVar3;
    }
    return (double)(uVar9 + (uVar7 <= uVar6) >> ((ulonglong)(-uVar5 - 0x3fe) & 0x3f) &
                    0xfffffffffffff | (ulonglong)dVar3);
  }
LAB_14001a09c:
  return (double)((ulonglong)dVar3 | 0x7ff0000000000000);
}

