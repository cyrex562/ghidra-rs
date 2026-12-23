
float __mulsf3(float param_1,float param_2)

{
  float fVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  
  uVar6 = (uint)param_1 >> 0x17 & 0xff;
  uVar7 = (uint)param_2 >> 0x17 & 0xff;
  uVar10 = (uint)param_2 & 0x7fffff;
  fVar1 = (float)(((uint)param_2 ^ (uint)param_1) & 0x80000000);
  uVar8 = (uint)param_1 & 0x7fffff;
  if ((uVar6 - 0xff < 0xffffff02) || (uVar7 - 0xff < 0xffffff02)) {
    fVar2 = ABS(param_1);
    if (0x7f800000 < (uint)fVar2) {
      return (float)((uint)param_1 | 0x400000);
    }
    fVar3 = ABS(param_2);
    if (0x7f800000 < (uint)fVar3) {
      return (float)((uint)param_2 | 0x400000);
    }
    fVar4 = fVar3;
    if ((fVar2 == INFINITY) || (fVar4 = fVar2, fVar3 == INFINITY)) {
      if (fVar4 == 0.0) {
        return NAN;
      }
      goto LAB_14001afa8;
    }
    if (fVar2 == 0.0) {
      return fVar1;
    }
    if (fVar3 == 0.0) {
      return fVar1;
    }
    if ((uint)fVar2 < 0x800000) {
      uVar12 = (int)LZCOUNT(uVar8) + 0x38;
      uVar8 = uVar8 << (ulonglong)(uVar12 & 0x1f);
      iVar11 = 1 - (uVar12 & 0x3f);
    }
    else {
      iVar11 = 0;
    }
    if ((uint)fVar3 < 0x800000) {
      uVar12 = (int)LZCOUNT(uVar10) + 0x38;
      uVar10 = uVar10 << (ulonglong)(uVar12 & 0x1f);
      iVar11 = (iVar11 - (uVar12 & 0x3f)) + 1;
    }
  }
  else {
    iVar11 = 0;
  }
  uVar9 = (ulonglong)(uVar10 << 8 | 0x80000000) * (ulonglong)(uVar8 | 0x800000);
  uVar12 = (uint)(uVar9 >> 0x20);
  uVar8 = (uVar12 & 0x800000) >> 0x17;
  uVar10 = (uint)(((ulonglong)uVar12 << 0x20 | uVar9 & 0xffffffff) >> 0x1f);
  if ((uVar9 >> 0x20 & 0x800000) != 0) {
    uVar10 = uVar12;
  }
  iVar11 = uVar6 + uVar7 + iVar11 + uVar8;
  iVar5 = iVar11 + -0x7f;
  if (iVar5 < 0xff) {
    uVar8 = (int)uVar9 << (ulonglong)(uVar8 ^ 1);
    uVar6 = iVar11 - 0x80;
    if (iVar5 < 1) {
      uVar12 = 1 - iVar5;
      if (0x1f < uVar12) {
        return fVar1;
      }
      uVar7 = uVar10 >> (ulonglong)(uVar12 & 0x1f);
      uVar8 = uVar10 << (ulonglong)(uVar6 & 0x1f) | uVar8 >> (ulonglong)(uVar12 & 0x1f) |
              (uint)(uVar8 << (ulonglong)(uVar6 & 0x1f) != 0);
    }
    else {
      uVar7 = uVar10 & 0x7fffff | iVar5 * 0x800000;
    }
    if (0x80000000 < uVar8) {
      uVar7 = uVar7 + 1;
    }
    uVar10 = uVar7 & 1;
    if (uVar8 != 0x80000000) {
      uVar10 = 0;
    }
    return (float)(uVar10 + uVar7 | (uint)fVar1);
  }
LAB_14001afa8:
  return (float)((uint)fVar1 | 0x7f800000);
}

