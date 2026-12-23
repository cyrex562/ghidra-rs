
double __cdecl add_f64(double param_1,double param_2)

{
  double dVar1;
  byte bVar2;
  int iVar3;
  double dVar4;
  ulonglong uVar5;
  double dVar6;
  double dVar7;
  ulonglong uVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  
  dVar6 = ABS(param_1);
  dVar4 = ABS(param_2);
  if (((longlong)dVar6 + 0x8010000000000000U < 0x8010000000000001) ||
     ((longlong)dVar4 + 0x8010000000000000U < 0x8010000000000001)) {
    if (0x7ff0000000000000 < (ulonglong)dVar6) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    if (0x7ff0000000000000 < (ulonglong)dVar4) {
      return (double)((ulonglong)param_2 | 0x8000000000000);
    }
    if (dVar6 == INFINITY) {
      if (SBORROW8(0,(ulonglong)param_2 ^ (ulonglong)param_1)) {
        param_1 = NAN;
      }
      return param_1;
    }
    if (dVar4 == INFINITY) {
      return param_2;
    }
    if (dVar6 == 0.0) {
      if (dVar4 == 0.0) {
        return (double)((ulonglong)param_2 & (ulonglong)param_1);
      }
      return param_2;
    }
    if (dVar4 == 0.0) {
      return param_1;
    }
  }
  dVar7 = param_1;
  dVar1 = param_2;
  if ((ulonglong)dVar6 < (ulonglong)dVar4) {
    dVar7 = param_2;
    dVar1 = param_1;
  }
  uVar9 = (uint)((ulonglong)dVar1 >> 0x34) & 0x7ff;
  uVar13 = (ulonglong)dVar7 & 0xfffffffffffff;
  uVar10 = (uint)((ulonglong)dVar7 >> 0x34) & 0x7ff;
  if (uVar10 == 0) {
    lVar12 = 0x3f;
    if (uVar13 != 0) {
      for (; uVar13 >> lVar12 == 0; lVar12 = lVar12 + -1) {
      }
    }
    bVar2 = ((byte)lVar12 ^ 0x3f) + 0x75;
    uVar13 = uVar13 << (bVar2 & 0x3f);
    uVar10 = 1 - (bVar2 & 0x7f);
  }
  uVar11 = (ulonglong)uVar10;
  uVar5 = (ulonglong)dVar1 & 0xfffffffffffff;
  if (uVar9 == 0) {
    uVar5 = (ulonglong)dVar1 & 0xfffffffffffff;
    lVar12 = 0x3f;
    if (uVar5 != 0) {
      for (; uVar5 >> lVar12 == 0; lVar12 = lVar12 + -1) {
      }
    }
    bVar2 = ((byte)lVar12 ^ 0x3f) + 0x75;
    uVar5 = uVar5 << (bVar2 & 0x3f);
    uVar9 = 1 - (bVar2 & 0x7f);
  }
  uVar8 = uVar5 << 3 | 0x80000000000000;
  uVar9 = uVar10 - uVar9;
  uVar5 = uVar8;
  if ((uVar9 != 0) && (uVar5 = 1, uVar9 < 0x40)) {
    uVar5 = uVar8 >> ((byte)uVar9 & 0x3f) | (ulonglong)(uVar8 << (-(byte)uVar9 & 0x3f) != 0);
  }
  uVar8 = (ulonglong)dVar7 & 0x8000000000000000;
  uVar13 = uVar13 << 3 | 0x80000000000000;
  if ((longlong)((ulonglong)param_2 ^ (ulonglong)param_1) < 0) {
    uVar13 = uVar13 - uVar5;
    if (uVar13 == 0) {
      return 0.0;
    }
    if (uVar13 < 0x80000000000000) {
      lVar12 = 0x3f;
      if (uVar13 != 0) {
        for (; uVar13 >> lVar12 == 0; lVar12 = lVar12 + -1) {
        }
      }
      iVar3 = ((uint)lVar12 ^ 0x3f) - 8;
      uVar13 = uVar13 << ((byte)iVar3 & 0x3f);
      uVar11 = (ulonglong)(uVar10 - iVar3);
      goto LAB_14002c0c4;
    }
  }
  else {
    uVar13 = uVar13 + uVar5;
    if ((uVar13 >> 0x38 & 1) != 0) {
      uVar13 = uVar13 >> 1 | (ulonglong)((uint)uVar5 & 1);
      uVar11 = (ulonglong)(uVar10 + 1);
    }
  }
  if (0x7fe < (int)uVar11) {
    return (double)(uVar8 | 0x7ff0000000000000);
  }
LAB_14002c0c4:
  if ((int)uVar11 < 1) {
    dVar4 = (double)(uVar13 >> (4U - (char)uVar11 & 0x3f) | uVar8);
  }
  else {
    uVar9 = (uint)uVar13 & 7;
    lVar12 = ((uVar11 << 0x34 | uVar13 >> 3 & 0xfffffffffffff | uVar8) + 1) - (ulonglong)(uVar9 < 5)
    ;
    dVar4 = (double)((ulonglong)((uint)(uVar9 == 4) & (uint)lVar12) + lVar12);
  }
  return dVar4;
}

