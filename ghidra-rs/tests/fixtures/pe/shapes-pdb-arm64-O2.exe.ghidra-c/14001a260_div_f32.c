
float div_f32(float param_1,float param_2)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  float fVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  ulonglong uVar10;
  float fVar11;
  
  uVar3 = (uint)param_1 >> 0x17 & 0xff;
  uVar4 = (uint)param_2 >> 0x17 & 0xff;
  uVar7 = (uint)param_2 & 0x7fffff;
  fVar5 = (float)(((uint)param_2 ^ (uint)param_1) & 0x80000000);
  uVar6 = (uint)param_1 & 0x7fffff;
  if ((uVar3 - 0xff < 0xffffff02) || (uVar4 - 0xff < 0xffffff02)) {
    fVar11 = ABS(param_1);
    if (0x7f800000 < (uint)fVar11) {
      return (float)((uint)param_1 | 0x400000);
    }
    fVar1 = ABS(param_2);
    if (0x7f800000 < (uint)fVar1) {
      return (float)((uint)param_2 | 0x400000);
    }
    if (fVar11 == INFINITY) {
      if (fVar1 == INFINITY) {
        return NAN;
      }
      goto LAB_14001a338;
    }
    if (fVar1 == INFINITY) {
      return fVar5;
    }
    if (fVar11 == 0.0) {
      fVar11 = NAN;
      if (fVar1 != 0.0) {
        fVar11 = fVar5;
      }
      return fVar11;
    }
    if (fVar1 == 0.0) goto LAB_14001a338;
    if ((uint)fVar11 < 0x800000) {
      uVar2 = (int)LZCOUNT(uVar6) + 0x38;
      uVar6 = uVar6 << (ulonglong)(uVar2 & 0x1f);
      iVar9 = 1 - (uVar2 & 0x3f);
    }
    else {
      iVar9 = 0;
    }
    uVar2 = (int)LZCOUNT(uVar7) + 0x38;
    iVar8 = (uVar2 & 0x3f) + iVar9 + -1;
    uVar2 = uVar7 << (ulonglong)(uVar2 & 0x1f);
    if (0x7fffff < (uint)fVar1) {
      iVar8 = iVar9;
      uVar2 = uVar7;
    }
    uVar7 = uVar2;
  }
  else {
    iVar8 = 0;
  }
  uVar7 = uVar7 | 0x800000;
  uVar2 = uVar7 * 0x100;
  uVar3 = iVar8 + (uVar3 - uVar4);
  uVar4 = uVar7 * -0x100 + 0x7504f333;
  uVar10 = (-((ulonglong)uVar4 * (ulonglong)uVar2 >> 0x20) & 0xffffffff) * (ulonglong)uVar4 >> 0x1f;
  uVar10 = (uVar10 & 0xffffffff) *
           (-((uVar10 & 0xffffffff) * (ulonglong)uVar2 >> 0x20) & 0xffffffff) >> 0x1f;
  uVar10 = (((uVar10 & 0xffffffff) *
             (-((uVar10 & 0xffffffff) * (ulonglong)uVar2 >> 0x20) & 0xffffffff) >> 0x1f) +
            0xfffffffe & 0xffffffff) * (ulonglong)(uVar6 << 1 | 0x1000000);
  uVar4 = (uint)(uVar10 >> 0x20);
  uVar2 = uVar3 - 1;
  iVar9 = uVar6 * 0x1000000 - uVar7 * uVar4;
  if (uVar10 >> 0x38 != 0) {
    uVar2 = uVar3;
    iVar9 = uVar6 * 0x800000 - (uVar4 >> 1) * uVar7;
    uVar4 = uVar4 >> 1;
  }
  if (0x7f < (int)uVar2) {
LAB_14001a338:
    return (float)((uint)fVar5 | 0x7f800000);
  }
  uVar6 = iVar9 << 1;
  if (-0x7f < (int)uVar2) {
    uVar3 = uVar4 & 0x7fffff | (uint)fVar5;
    if (uVar7 <= uVar6) {
      uVar3 = uVar3 + 1;
    }
    return (float)(uVar3 + (uVar2 + 0x7f) * 0x800000);
  }
  if (uVar2 + 0x7f == 0) {
    uVar3 = uVar4 & 0x7fffff;
    if (uVar7 <= uVar6) {
      uVar3 = uVar3 + 1;
    }
    if (uVar3 < 0x800000) goto LAB_14001a438;
    fVar5 = (float)((uint)fVar5 | 0x800000);
  }
  else if (0xffffff69 < uVar2) {
LAB_14001a438:
    if (uVar7 <= uVar6) {
      uVar4 = uVar4 + 1;
    }
    return (float)(uVar4 >> (ulonglong)(-uVar2 - 0x7e & 0x1f) & 0x7fffff | (uint)fVar5);
  }
  return fVar5;
}

