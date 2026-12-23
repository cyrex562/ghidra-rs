
float add_f32(float param_1,float param_2)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  uint uVar5;
  float fVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  
  fVar6 = ABS(param_1);
  fVar2 = ABS(param_2);
  if (((int)fVar6 + 0x80800000U < 0x80800001) || ((int)fVar2 + 0x80800000U < 0x80800001)) {
    if (0x7f800000 < (uint)fVar6) {
      return (float)((uint)param_1 | 0x400000);
    }
    if (0x7f800000 < (uint)fVar2) {
      return (float)((uint)param_2 | 0x400000);
    }
    if (fVar6 == INFINITY) {
      fVar6 = NAN;
      if (((uint)param_2 ^ (uint)param_1) != 0x80000000) {
        fVar6 = param_1;
      }
      return fVar6;
    }
    if (fVar2 == INFINITY) {
      return param_2;
    }
    if (fVar6 == 0.0) {
      if (fVar2 == 0.0) {
        return (float)((uint)param_2 & (uint)param_1);
      }
      return param_2;
    }
    if (fVar2 == 0.0) {
      return param_1;
    }
  }
  fVar3 = param_1;
  fVar4 = param_2;
  if ((uint)fVar2 <= (uint)fVar6) {
    fVar3 = param_2;
    fVar4 = param_1;
  }
  uVar5 = (uint)fVar4 >> 0x17 & 0xff;
  uVar9 = (uint)fVar3 >> 0x17 & 0xff;
  uVar7 = (uint)fVar4 & 0x7fffff;
  uVar8 = (uint)fVar3 & 0x7fffff;
  if (uVar5 == 0) {
    uVar5 = (int)LZCOUNT(uVar7) + 0x38;
    uVar7 = uVar7 << (ulonglong)(uVar5 & 0x1f);
    uVar5 = 1 - (uVar5 & 0x3f);
    if (uVar9 != 0) goto LAB_14001be1c;
LAB_14001bea4:
    uVar1 = (int)LZCOUNT(uVar8) + 0x38;
    uVar7 = uVar7 << 3;
    uVar9 = uVar5 - (1 - (uVar1 & 0x3f));
    uVar8 = (uVar8 << (ulonglong)(uVar1 & 0x1f)) << 3 | 0x4000000;
    if (uVar9 == 0) goto joined_r0x00014001befc;
LAB_14001bed4:
    if (uVar9 < 0x20) {
      uVar8 = uVar8 >> (ulonglong)(uVar9 & 0x1f) | (uint)(uVar8 << (ulonglong)(-uVar9 & 0x1f) != 0);
      goto joined_r0x00014001befc;
    }
    uVar8 = 1;
    uVar7 = uVar7 | 0x4000000;
    if (-1 < (int)((uint)param_2 ^ (uint)param_1)) goto LAB_14001be40;
LAB_14001bf00:
    uVar7 = uVar7 - uVar8;
    if (uVar7 == 0) {
      return 0.0;
    }
    if (uVar7 >> 0x1a == 0) {
      uVar8 = (int)LZCOUNT(uVar7) - 5;
      uVar7 = uVar7 << (ulonglong)(uVar8 & 0x1f);
      uVar5 = uVar5 - uVar8;
      goto LAB_14001bf38;
    }
  }
  else {
    if (uVar9 == 0) goto LAB_14001bea4;
LAB_14001be1c:
    uVar7 = uVar7 << 3;
    uVar9 = uVar5 - uVar9;
    uVar8 = uVar8 << 3 | 0x4000000;
    if (uVar9 != 0) goto LAB_14001bed4;
joined_r0x00014001befc:
    uVar7 = uVar7 | 0x4000000;
    if ((int)((uint)param_2 ^ (uint)param_1) < 0) goto LAB_14001bf00;
LAB_14001be40:
    uVar7 = uVar8 + uVar7;
    if ((uVar7 >> 0x1b & 1) != 0) {
      uVar5 = uVar5 + 1;
      uVar7 = uVar8 & 1 | uVar7 >> 1;
    }
  }
  if (0xfe < (int)uVar5) {
    return (float)((uint)fVar4 & 0x80000000 | 0x7f800000);
  }
LAB_14001bf38:
  if ((int)uVar5 < 1) {
    fVar6 = (float)(uVar7 >> (ulonglong)(4 - uVar5 & 0x1f) | (uint)fVar4 & 0x80000000);
  }
  else {
    uVar5 = uVar7 >> 3 & 0x7fffff | uVar5 << 0x17 | (uint)fVar4 & 0x80000000;
    if (4 < (uVar7 & 7)) {
      uVar5 = uVar5 + 1;
    }
    uVar8 = uVar5 & 1;
    if ((uVar7 & 7) != 4) {
      uVar8 = 0;
    }
    fVar6 = (float)(uVar8 + uVar5);
  }
  return fVar6;
}

