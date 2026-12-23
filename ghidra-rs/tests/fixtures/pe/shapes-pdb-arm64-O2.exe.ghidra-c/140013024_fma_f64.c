
double fma_f64(double param_1,double param_2,double param_3)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  
  if ((0x7fe < ((ulonglong)param_1 >> 0x34 & 0x7ff)) ||
     (0x7fe < ((ulonglong)param_2 >> 0x34 & 0x7ff))) {
LAB_140013084:
    return param_1 * param_2 + param_3;
  }
  if (0x7fe < ((ulonglong)param_3 >> 0x34 & 0x7ff)) {
    return param_3;
  }
  if ((param_1 == 0.0) || (param_2 == 0.0)) goto LAB_140013084;
  if (param_3 == 0.0) {
    return param_1 * param_2;
  }
  uVar3 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar3 == 0x7ff) {
LAB_1400130f4:
    iVar6 = 0;
  }
  else if (uVar3 == 0) {
    if (((ulonglong)param_1 & 0xfffffffffffff) == 0) goto LAB_1400130f4;
    uVar3 = (uint)LZCOUNT((longlong)param_1 << 0xc);
    uVar4 = (longlong)param_1 << ((ulonglong)(uVar3 + 1) & 0x3f) & 0xfffffffffffff;
    if (0x32 < (uVar3 & 0x3f)) {
      uVar4 = 0;
    }
    param_1 = (double)((ulonglong)param_1 & 0x8000000000000000 | uVar4 | 0x3fe0000000000000);
    iVar6 = -0x3fe - uVar3;
  }
  else {
    iVar6 = uVar3 - 0x3fe;
    param_1 = (double)((ulonglong)param_1 & 0x800fffffffffffff | 0x3fe0000000000000);
  }
  uVar3 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
  if (uVar3 == 0x7ff) {
LAB_14001315c:
    iVar5 = 0;
  }
  else if (uVar3 == 0) {
    if (((ulonglong)param_2 & 0xfffffffffffff) == 0) goto LAB_14001315c;
    uVar3 = (uint)LZCOUNT((longlong)param_2 << 0xc);
    uVar4 = (longlong)param_2 << ((ulonglong)(uVar3 + 1) & 0x3f) & 0xfffffffffffff;
    if (0x32 < (uVar3 & 0x3f)) {
      uVar4 = 0;
    }
    param_2 = (double)((ulonglong)param_2 & 0x8000000000000000 | uVar4 | 0x3fe0000000000000);
    iVar5 = -0x3fe - uVar3;
  }
  else {
    iVar5 = uVar3 - 0x3fe;
    param_2 = (double)((ulonglong)param_2 & 0x800fffffffffffff | 0x3fe0000000000000);
  }
  uVar3 = (uint)((ulonglong)param_3 >> 0x34) & 0x7ff;
  if (uVar3 != 0x7ff) {
    if (uVar3 != 0) {
      iVar7 = uVar3 - 0x3fe;
      param_3 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
      goto LAB_1400131d8;
    }
    if (((ulonglong)param_3 & 0xfffffffffffff) != 0) {
      uVar3 = (uint)LZCOUNT((longlong)param_3 << 0xc);
      uVar4 = (longlong)param_3 << ((ulonglong)(uVar3 + 1) & 0x3f) & 0xfffffffffffff;
      if (0x32 < (uVar3 & 0x3f)) {
        uVar4 = 0;
      }
      param_3 = (double)((ulonglong)param_3 & 0x8000000000000000 | uVar4 | 0x3fe0000000000000);
      iVar7 = -0x3fe - uVar3;
      goto LAB_1400131d8;
    }
  }
  iVar7 = 0;
LAB_1400131d8:
  iVar5 = iVar5 + iVar6;
  if (iVar5 - iVar7 < 0x6b) {
    dVar8 = ldexp__func_35(param_3,-(iVar5 - iVar7));
  }
  else {
    dVar8 = (double)((ulonglong)param_3 ^
                    ((ulonglong)param_3 ^ 0x10000000000000) & 0x7ff8000000000000);
  }
  dVar11 = param_1 * 134217729.0 + (param_1 - param_1 * 134217729.0);
  dVar9 = param_2 * 134217729.0 + (param_2 - param_2 * 134217729.0);
  dVar12 = (param_1 - dVar11) * dVar9 + dVar11 * (param_2 - dVar9);
  dVar10 = dVar11 * dVar9 + dVar12;
  dVar13 = dVar10 + dVar8;
  dVar9 = (param_1 - dVar11) * (param_2 - dVar9) + dVar12 + (dVar11 * dVar9 - dVar10);
  if (dVar13 == 0.0) {
    dVar8 = ldexp__func_35(dVar9,iVar5);
    return dVar13 + dVar8;
  }
  dVar10 = (dVar8 - (dVar13 - dVar10)) + (dVar10 - (dVar13 - (dVar13 - dVar10)));
  dVar8 = dVar9 + dVar10;
  dVar9 = (dVar9 - (dVar8 - dVar10)) + (dVar10 - (dVar8 - (dVar8 - dVar10)));
  if ((dVar9 != 0.0) && (((ulonglong)dVar8 & 1) == 0)) {
    dVar8 = (double)(((ulonglong)dVar8 | 1) - (((ulonglong)dVar9 ^ (ulonglong)dVar8) >> 0x3e));
  }
  dVar9 = ABS(dVar13);
  uVar4 = (ulonglong)dVar13 >> 0x34 & 0x7ff;
  iVar6 = -0x80000000;
  if ((ulonglong)dVar9 < 0x7ff0000000000001) {
    iVar6 = 0x7fffffff;
  }
  iVar2 = (int)uVar4;
  iVar7 = -0x80000000;
  if (dVar9 != 0.0) {
    iVar7 = -0x3f3 - (int)LZCOUNT(dVar9);
  }
  iVar1 = iVar2 + -0x3ff;
  if (iVar2 == 0) {
    iVar1 = iVar7;
  }
  if (uVar4 != 0x7ff) {
    iVar6 = iVar1;
  }
  if (iVar6 + iVar5 < -0x3fe) {
    dVar8 = add_and_denorm(dVar13,dVar8,iVar5);
    return dVar8;
  }
  dVar8 = ldexp__func_35(dVar13 + dVar8,iVar5);
  return dVar8;
}

