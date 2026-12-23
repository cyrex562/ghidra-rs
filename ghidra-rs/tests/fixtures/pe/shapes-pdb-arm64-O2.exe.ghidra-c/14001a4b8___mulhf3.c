
float2 __mulhf3(float2 param_1,float2 param_2)

{
  uint uVar1;
  float2 fVar2;
  float2 fVar3;
  float2 fVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  float2 fVar8;
  ushort uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  
  uVar6 = ((ushort)param_1 & 0x7c00) >> 10;
  uVar7 = ((ushort)param_2 & 0x7c00) >> 10;
  uVar11 = (ushort)param_2 & 0x3ff;
  fVar2 = (float2)(((ushort)param_2 ^ (ushort)param_1) & 0x8000);
  uVar10 = (ushort)param_1 & 0x3ff;
  if (uVar6 - 0x1f < 0xffffffe2 || uVar7 - 0x1f < 0xffffffe2) {
    fVar3 = ABS(param_1);
    if (0x7c00 < (ushort)fVar3) {
      return (float2)((ushort)param_1 | 0x200);
    }
    fVar8 = ABS(param_2);
    fVar4 = ABS(param_2);
    if (0x7c00 < (ushort)fVar4) {
      return (float2)((ushort)param_2 | 0x200);
    }
    if ((fVar3 == FLOAT_UNKNOWN) || (param_2 = param_1, fVar4 == FLOAT_UNKNOWN)) {
      if (ABS(param_2) == FLOAT_UNKNOWN) {
        return FLOAT_UNKNOWN;
      }
      goto LAB_14001a564;
    }
    if (ABS(param_1) == FLOAT_UNKNOWN) {
      return fVar2;
    }
    if (fVar8 == FLOAT_UNKNOWN) {
      return fVar2;
    }
    if ((ushort)fVar3 < 0x400) {
      uVar1 = (int)LZCOUNT(uVar10) + 0xb;
      uVar10 = uVar10 << (ulonglong)(uVar1 & 0x1f);
      iVar12 = 1 - (uVar1 & 0x1f);
    }
    else {
      iVar12 = 0;
    }
    if ((ushort)fVar4 < 0x400) {
      uVar1 = (int)LZCOUNT(uVar11) + 0xb;
      uVar11 = uVar11 << (ulonglong)(uVar1 & 0x1f);
      iVar12 = (iVar12 - (uVar1 & 0x1f)) + 1;
    }
  }
  else {
    iVar12 = 0;
  }
  uVar10 = ((uVar11 & 0x7ff) << 5 | 0x8000) * (uVar10 & 0xffff | 0x400);
  uVar1 = uVar10 >> 0x10;
  uVar5 = (uVar1 & 0x400) >> 10;
  iVar12 = uVar7 + uVar6 + iVar12 + uVar5 + -0xf;
  uVar11 = (uint)(CONCAT44(uVar1,uVar10 * 0x10000) >> 0x1f);
  if ((uVar1 & 0x400) != 0) {
    uVar11 = uVar1;
  }
  if (iVar12 < 0x1f) {
    uVar10 = uVar10 << (ulonglong)(uVar5 ^ 1);
    if (iVar12 < 1) {
      uVar6 = 1 - iVar12;
      if (0xf < uVar6) {
        return fVar2;
      }
      uVar9 = (ushort)((uVar11 & 0xffff) >> (ulonglong)(uVar6 & 0x1f));
      uVar10 = uVar11 << (ulonglong)(-uVar6 & 0xf) | (uVar10 & 0xffff) >> (ulonglong)(uVar6 & 0x1f)
               | (uint)((uVar10 << (ulonglong)(-uVar6 & 0xf) & 0xffff) != 0);
    }
    else {
      uVar9 = (ushort)uVar11 & 0x3ff | (short)iVar12 * 0x400;
    }
    if (0x8000 < (uVar10 & 0xffff)) {
      uVar9 = uVar9 + 1;
    }
    return (float2)(((uVar10 & 0xffff) == 0x8000 & uVar9) + uVar9 | (ushort)fVar2);
  }
LAB_14001a564:
  return (float2)((ushort)fVar2 | 0x7c00);
}

