
double __cdecl __divdf3(double param_1,double param_2)

{
  double dVar1;
  byte bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  int iVar8;
  ulonglong uVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  double dVar15;
  double dVar16;
  
  uVar10 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  uVar5 = (uint)((ulonglong)param_2 >> 0x34) & 0x7ff;
  dVar1 = (double)(((ulonglong)param_2 ^ (ulonglong)param_1) & 0x8000000000000000);
  uVar11 = (ulonglong)param_1 & 0xfffffffffffff;
  uVar13 = (ulonglong)param_2 & 0xfffffffffffff;
  if ((uVar10 - 0x7ff < 0xfffff802) || (iVar8 = 0, uVar5 - 0x7ff < 0xfffff802)) {
    dVar16 = ABS(param_1);
    if (0x7ff0000000000000 < (ulonglong)dVar16) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    dVar15 = ABS(param_2);
    if (0x7ff0000000000000 < (ulonglong)dVar15) {
      return (double)((ulonglong)param_2 | 0x8000000000000);
    }
    if (dVar16 == INFINITY) {
      if (dVar15 == INFINITY) {
        return NAN;
      }
      goto code_r0x000140029f13;
    }
    if (dVar15 == INFINITY) {
      return dVar1;
    }
    if (dVar16 == 0.0) {
      if (dVar15 == 0.0) {
        return NAN;
      }
      return dVar1;
    }
    if (dVar15 == 0.0) goto code_r0x000140029f13;
    iVar8 = 0;
    if ((ulonglong)dVar16 < 0x10000000000000) {
      lVar12 = 0x3f;
      if (uVar11 != 0) {
        for (; uVar11 >> lVar12 == 0; lVar12 = lVar12 + -1) {
        }
      }
      bVar2 = ((byte)lVar12 ^ 0x3f) + 0x75;
      uVar11 = uVar11 << (bVar2 & 0x3f);
      iVar8 = 1 - (bVar2 & 0x7f);
    }
    if ((ulonglong)dVar15 < 0x10000000000000) {
      lVar12 = 0x3f;
      if (uVar13 != 0) {
        for (; uVar13 >> lVar12 == 0; lVar12 = lVar12 + -1) {
        }
      }
      bVar2 = ((byte)lVar12 ^ 0x3f) + 0x75;
      uVar13 = uVar13 << (bVar2 & 0x3f);
      iVar8 = iVar8 + (bVar2 & 0x7f) + -1;
    }
  }
  uVar3 = uVar13 | 0x10000000000000;
  uVar5 = (uVar10 - uVar5) + iVar8;
  uVar4 = (ulonglong)(0x7504f333 - (int)(uVar3 >> 0x15));
  uVar6 = (uVar13 & 0x1fffffffe00000 | 0x10000000000000) >> 0x15;
  uVar4 = (uint)-(int)(uVar4 * uVar6 >> 0x20) * uVar4 >> 0x1f & 0xffffffff;
  uVar4 = (uint)-(int)(uVar4 * uVar6 >> 0x20) * uVar4 >> 0x1f & 0xffffffff;
  uVar4 = (ulonglong)((int)((uint)-(int)(uVar4 * uVar6 >> 0x20) * uVar4 >> 0x1f) - 1);
  uVar13 = -(((uint)((int)uVar13 << 0xb) * uVar4 >> 0x20) + uVar6 * uVar4);
  uVar14 = (((uVar13 & 0xffffffff) * uVar4 >> 0x20) + (uVar13 >> 0x20) * uVar4) - 2;
  uVar13 = uVar11 * 4 & 0xffffffff;
  uVar6 = uVar14 & 0xffffffff;
  uVar14 = uVar14 >> 0x20;
  uVar4 = uVar13 * uVar14;
  uVar9 = (uVar11 & 0x3fffffffffffffff) >> 0x1e | 0x400000;
  uVar7 = uVar6 * uVar9;
  uVar13 = ((uVar7 & 0xffffffff) + (uVar4 & 0xffffffff) + (uVar6 * uVar13 >> 0x20) >> 0x20) +
           (uVar7 >> 0x20) + uVar9 * uVar14 + (uVar4 >> 0x20);
  if (uVar13 >> 0x35 == 0) {
    lVar12 = (uVar11 << 0x35) - uVar13 * uVar3;
    uVar5 = uVar5 - 1;
  }
  else {
    uVar13 = uVar13 >> 1;
    lVar12 = (uVar11 << 0x34) - uVar13 * uVar3;
  }
  if ((int)uVar5 < 0x400) {
    uVar11 = lVar12 * 2;
    if ((int)uVar5 < -0x3fe) {
      if (uVar5 + 0x3ff == 0) {
        uVar11 = (ulonglong)(uVar3 <= uVar11);
        if ((uVar13 & 0xfffffffffffff) + uVar11 == 0x10000000000000) {
          return (double)((longlong)dVar1 + 0x10000000000000);
        }
      }
      else {
        if (uVar5 < 0xfffffbcd) {
          return dVar1;
        }
        uVar11 = (ulonglong)(uVar3 <= uVar11);
      }
      dVar1 = (double)(uVar13 + uVar11 >> (2U - (char)uVar5 & 0x3f) & 0xfffffffffffff |
                      (ulonglong)dVar1);
    }
    else {
      dVar1 = (double)((((uVar13 & 0xfffffffffffff | (ulonglong)dVar1) + 1) -
                       (ulonglong)(uVar11 < uVar3)) + ((ulonglong)(uVar5 + 0x3ff) << 0x34));
    }
    return dVar1;
  }
code_r0x000140029f13:
  return (double)((ulonglong)dVar1 | 0x7ff0000000000000);
}

