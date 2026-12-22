
/* WARNING: Removing unreachable block (ram,0x00460b10) */
/* WARNING: Removing unreachable block (ram,0x00460b70) */
/* WARNING: Removing unreachable block (ram,0x00460330) */
/* WARNING: Removing unreachable block (ram,0x00460b5c) */
/* WARNING: Removing unreachable block (ram,0x00460a58) */
/* WARNING: Removing unreachable block (ram,0x00460998) */
/* WARNING: Removing unreachable block (ram,0x00460400) */
/* WARNING: Removing unreachable block (ram,0x00460410) */

double fma(double __x,double __y,double __z)

{
  uint uVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  ulonglong uVar6;
  int iVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  double dVar14;
  double dVar15;
  char cVar16;
  double local_res7ef;
  
  iVar7 = 0x7fffffff;
  if ((0x7fefffffffffffff < (ulonglong)ABS(__x)) || (0x7fefffffffffffff < (ulonglong)ABS(__y))) {
LAB_00460408:
    return __x * __y + __z;
  }
  if (0x7fefffffffffffff < (ulonglong)ABS(__z)) {
    return __z;
  }
  dVar15 = (double)fzerod();
  if (((char)((__x < dVar15) + (dVar15 < __x) * '\x02' + (NAN(__x) || NAN(dVar15)) * '\x03') == '\0'
      ) || ((char)((__y < dVar15) + (dVar15 < __y) * '\x02' + (NAN(__y) || NAN(dVar15)) * '\x03') ==
            '\0')) goto LAB_00460408;
  cVar16 = (__z < dVar15) + (dVar15 < __z) * '\x02' + (NAN(__z) || NAN(dVar15)) * '\x03';
  if ((cVar16 != '\x01' && cVar16 != '\x02') && cVar16 != '\x03') {
    return __x * __y;
  }
  uVar1 = (uint)((ulonglong)__x >> 0x34) & 0x7ff;
  if (uVar1 == 0x7ff) {
LAB_004605a8:
    iVar4 = 0;
  }
  else if (uVar1 == 0) {
    if (((ulonglong)__x & 0xfffffffffffff) == 0) goto LAB_004605a8;
    uVar6 = (ulonglong)__x | ((ulonglong)__x & 0xffffffffffffe) >> 1;
    uVar6 = uVar6 | (uVar6 & 0xffffffffffffc) >> 2;
    uVar6 = uVar6 | (uVar6 & 0xffffffffffff0) >> 4;
    uVar6 = uVar6 | (uVar6 & 0xfffffffffff00) >> 8;
    uVar6 = uVar6 | (uVar6 & 0xfffffffff0000) >> 0x10;
    uVar6 = uVar6 | (uVar6 & 0xfffff00000000) >> 0x20;
    uVar6 = (~uVar6 & 0xfffffffffffff) - ((uVar6 ^ 0xffffffffffffffff) >> 1 & 0x5555555555555);
    uVar6 = (uVar6 & 0x3333333333333333) + (uVar6 >> 2 & 0x3333333333333333);
    bVar2 = (byte)((uVar6 + (uVar6 >> 4) & 0xf0f0f0f0f0f0f0f) * 0x101010101010101 >> 0x38);
    uVar6 = 0;
    if (bVar2 < 0x33) {
      uVar6 = (longlong)__x << (bVar2 + 1 & 0x3f) & 0xfffffffffffff;
    }
    __x = (double)((ulonglong)__x & 0x8000000000000000 | uVar6 | 0x3fe0000000000000);
    iVar4 = -0x3fe - (uint)bVar2;
  }
  else {
    __x = (double)((ulonglong)__x & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar4 = uVar1 - 0x3fe;
  }
  uVar1 = (uint)((ulonglong)__y >> 0x34) & 0x7ff;
  if (uVar1 == 0x7ff) {
LAB_00460774:
    iVar5 = 0;
    dVar14 = __y;
  }
  else if (uVar1 == 0) {
    if (((ulonglong)__y & 0xfffffffffffff) == 0) goto LAB_00460774;
    uVar6 = (ulonglong)__y | ((ulonglong)__y & 0xffffffffffffe) >> 1;
    uVar6 = uVar6 | (uVar6 & 0xffffffffffffc) >> 2;
    uVar6 = uVar6 | (uVar6 & 0xffffffffffff0) >> 4;
    uVar6 = uVar6 | (uVar6 & 0xfffffffffff00) >> 8;
    uVar6 = uVar6 | (uVar6 & 0xfffffffff0000) >> 0x10;
    uVar6 = uVar6 | (uVar6 & 0xfffff00000000) >> 0x20;
    uVar6 = (~uVar6 & 0xfffffffffffff) - ((uVar6 ^ 0xffffffffffffffff) >> 1 & 0x5555555555555);
    uVar6 = (uVar6 & 0x3333333333333333) + (uVar6 >> 2 & 0x3333333333333333);
    bVar2 = (byte)((uVar6 + (uVar6 >> 4) & 0xf0f0f0f0f0f0f0f) * 0x101010101010101 >> 0x38);
    uVar6 = 0;
    if (bVar2 < 0x33) {
      uVar6 = (longlong)__y << (bVar2 + 1 & 0x3f) & 0xfffffffffffff;
    }
    iVar5 = -0x3fe - (uint)bVar2;
    dVar14 = (double)((ulonglong)__y & 0x8000000000000000 | uVar6 | 0x3fe0000000000000);
  }
  else {
    dVar14 = (double)((ulonglong)__y & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar5 = uVar1 - 0x3fe;
  }
  uVar1 = (uint)((ulonglong)__z >> 0x34) & 0x7ff;
  if (uVar1 != 0x7ff) {
    if (uVar1 != 0) {
      __z = (double)((ulonglong)__z & 0x800fffffffffffff | 0x3fe0000000000000);
      iVar3 = uVar1 - 0x3fe;
      goto LAB_00460974;
    }
    if (((ulonglong)__z & 0xfffffffffffff) != 0) {
      uVar6 = (ulonglong)__z | ((ulonglong)__z & 0xffffffffffffe) >> 1;
      uVar6 = uVar6 | (uVar6 & 0xffffffffffffc) >> 2;
      uVar6 = uVar6 | (uVar6 & 0xffffffffffff0) >> 4;
      uVar6 = uVar6 | (uVar6 & 0xfffffffffff00) >> 8;
      uVar6 = uVar6 | (uVar6 & 0xfffffffff0000) >> 0x10;
      uVar6 = uVar6 | (uVar6 & 0xfffff00000000) >> 0x20;
      uVar6 = (~uVar6 & 0xfffffffffffff) - ((uVar6 ^ 0xffffffffffffffff) >> 1 & 0x5555555555555);
      uVar6 = (uVar6 & 0x3333333333333333) + (uVar6 >> 2 & 0x3333333333333333);
      bVar2 = (byte)((uVar6 + (uVar6 >> 4) & 0xf0f0f0f0f0f0f0f) * 0x101010101010101 >> 0x38);
      uVar6 = 0;
      if (bVar2 < 0x33) {
        uVar6 = (longlong)__z << (bVar2 + 1 & 0x3f) & 0xfffffffffffff;
      }
      __z = (double)((ulonglong)__z & 0x8000000000000000 | uVar6 | 0x3fe0000000000000);
      iVar3 = -0x3fe - (uint)bVar2;
      goto LAB_00460974;
    }
  }
  iVar3 = 0;
LAB_00460974:
  local_res7ef = __y;
  if ((iVar5 + iVar4) - iVar3 < 0x6b) {
    FUN_004465d8();
    dVar10 = __z;
  }
  else {
    dVar10 = 2.2250738585072014e-308;
    if (((ulonglong)__z & 0x8000000000000000) != 0) {
      dVar10 = -2.2250738585072014e-308;
    }
  }
  dVar11 = __x * 134217729.0 + (__x - __x * 134217729.0);
  dVar8 = dVar14 * 134217729.0 + (dVar14 - dVar14 * 134217729.0);
  dVar9 = (__x - dVar11) * dVar8 + dVar11 * (dVar14 - dVar8);
  dVar12 = dVar11 * dVar8 + dVar9;
  dVar13 = dVar12 + dVar10;
  cVar16 = (dVar13 < dVar15) + (dVar15 < dVar13) * '\x02' + (NAN(dVar13) || NAN(dVar15)) * '\x03';
  dVar14 = (__x - dVar11) * (dVar14 - dVar8) + dVar9 + (dVar11 * dVar8 - dVar12);
  if ((cVar16 != '\x01' && cVar16 != '\x02') && cVar16 != '\x03') {
    FUN_004465d8();
    return dVar13 + dVar14;
  }
  dVar8 = (dVar10 - (dVar13 - dVar12)) + (dVar12 - (dVar13 - (dVar13 - dVar12)));
  dVar10 = dVar14 + dVar8;
  dVar14 = (dVar14 - (dVar10 - dVar8)) + (dVar8 - (dVar10 - (dVar10 - dVar8)));
  if (((char)((dVar14 < dVar15) + (dVar15 < dVar14) * '\x02' + (NAN(dVar14) || NAN(dVar15)) * '\x03'
             ) != '\0') && (((ulonglong)dVar10 & 1) == 0)) {
    dVar10 = (double)(((ulonglong)dVar10 | 1) - (((ulonglong)dVar14 ^ (ulonglong)dVar10) >> 0x3e));
  }
  dVar15 = ABS(dVar13);
  if ((ulonglong)dVar15 >> 0x34 == 0x7ff) {
    if (0x7ff0000000000000 < (ulonglong)dVar15) {
      iVar7 = -0x80000000;
    }
  }
  else {
    uVar1 = (uint)((ulonglong)dVar15 >> 0x20);
    if (uVar1 >> 0x14 == 0) {
      if (dVar15 == 0.0) {
        iVar7 = -0x80000000;
      }
      else {
        __clzdi2();
        iVar7 = -0x3f3 - SUB84(dVar15,0);
      }
    }
    else {
      iVar7 = (uVar1 >> 0x14) - 0x3ff;
    }
  }
  if (iVar7 + iVar5 + iVar4 < -0x3fe) {
    FUN_00460b9c();
    return dVar13;
  }
  dVar13 = dVar13 + dVar10;
  FUN_004465d8();
  return dVar13;
}

