
float __cdecl div_f32(float param_1,float param_2)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  float fVar4;
  float fVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  int iVar10;
  ulonglong uVar11;
  
  uVar3 = (uint)param_1 >> 0x17 & 0xff;
  uVar8 = (uint)param_2 >> 0x17 & 0xff;
  fVar1 = (float)(((uint)param_2 ^ (uint)param_1) & 0x80000000);
  uVar6 = (uint)param_1 & 0x7fffff;
  uVar7 = (uint)param_2 & 0x7fffff;
  iVar10 = 0;
  if (uVar8 - 0xff < 0xffffff02 || uVar3 - 0xff < 0xffffff02) {
    fVar5 = ABS(param_1);
    if (0x7f800000 < (uint)fVar5) {
      return (float)((uint)param_1 | 0x400000);
    }
    fVar4 = ABS(param_2);
    if (0x7f800000 < (uint)fVar4) {
      return (float)((uint)param_2 | 0x400000);
    }
    if (fVar5 == INFINITY) {
      if (fVar4 == INFINITY) {
        return NAN;
      }
      goto LAB_14002a29c;
    }
    if (fVar4 == INFINITY) {
      return fVar1;
    }
    if (fVar5 == 0.0) {
      if (fVar4 == 0.0) {
        return NAN;
      }
      return fVar1;
    }
    if (fVar4 == 0.0) goto LAB_14002a29c;
    iVar10 = 0;
    if ((uint)fVar5 < 0x800000) {
      uVar2 = 0x1f;
      if (uVar6 != 0) {
        for (; uVar6 >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar2 = (uVar2 ^ 0x1f) + 0x38 & 0x3f;
      uVar6 = uVar6 << ((byte)uVar2 & 0x1f);
      iVar10 = 1 - uVar2;
    }
    if ((uint)fVar4 < 0x800000) {
      uVar2 = 0x1f;
      if (uVar7 != 0) {
        for (; uVar7 >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar2 = (uVar2 ^ 0x1f) + 0x38 & 0x3f;
      uVar7 = uVar7 << ((byte)uVar2 & 0x1f);
      iVar10 = iVar10 + uVar2 + -1;
    }
  }
  uVar7 = uVar7 | 0x800000;
  uVar3 = (uVar3 - uVar8) + iVar10;
  uVar11 = (ulonglong)(uVar7 * 0x100);
  uVar9 = (ulonglong)(uVar7 * -0x100 + 0x7504f333);
  uVar9 = (uint)-(int)(uVar9 * uVar11 >> 0x20) * uVar9 >> 0x1f & 0xffffffff;
  uVar9 = (uint)-(int)(uVar9 * uVar11 >> 0x20) * uVar9 >> 0x1f & 0xffffffff;
  uVar11 = (ulonglong)(uVar6 * 2 | 0x1000000) *
           (ulonglong)((int)((uint)-(int)(uVar11 * uVar9 >> 0x20) * uVar9 >> 0x1f) - 2);
  uVar8 = (uint)(uVar11 >> 0x20);
  if (uVar11 >> 0x38 == 0) {
    iVar10 = uVar6 * 0x1000000 - uVar7 * uVar8;
    uVar3 = uVar3 - 1;
  }
  else {
    uVar8 = uVar8 >> 1;
    iVar10 = uVar6 * 0x800000 - uVar8 * uVar7;
  }
  if ((int)uVar3 < 0x80) {
    uVar6 = iVar10 * 2;
    if ((int)uVar3 < -0x7e) {
      if (uVar3 + 0x7f == 0) {
        if (0x7fffff < ((uVar8 & 0x7fffff) + 1) - (uint)(uVar6 < uVar7)) {
          return (float)((uint)fVar1 | 0x800000);
        }
      }
      else if (uVar3 < 0xffffff6a) {
        return fVar1;
      }
      fVar1 = (float)((uVar8 + 1) - (uint)(uVar6 < uVar7) >> (0x82U - (char)uVar3 & 0x1f) & 0x7fffff
                     | (uint)fVar1);
    }
    else {
      fVar1 = (float)((((uVar8 & 0x7fffff | (uint)fVar1) + 1) - (uint)(uVar6 < uVar7)) +
                     (uVar3 + 0x7f) * 0x800000);
    }
    return fVar1;
  }
LAB_14002a29c:
  return (float)((uint)fVar1 | 0x7f800000);
}

