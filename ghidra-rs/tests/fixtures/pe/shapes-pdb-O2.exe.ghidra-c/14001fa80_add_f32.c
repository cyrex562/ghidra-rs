
float __cdecl add_f32(float param_1,float param_2)

{
  float fVar1;
  float fVar2;
  uint uVar3;
  int iVar4;
  float fVar5;
  float fVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  
  fVar2 = ABS(param_1);
  fVar5 = ABS(param_2);
  if ((int)fVar5 + 0x80800000U < 0x80800001 || (int)fVar2 + 0x80800000U < 0x80800001) {
    if (0x7f800000 < (uint)fVar2) {
      return (float)((uint)param_1 | 0x400000);
    }
    if (0x7f800000 < (uint)fVar5) {
      return (float)((uint)param_2 | 0x400000);
    }
    if (fVar2 == INFINITY) {
      if (SBORROW4(0,(uint)param_2 ^ (uint)param_1)) {
        param_1 = NAN;
      }
      return param_1;
    }
    if (fVar5 == INFINITY) {
      return param_2;
    }
    if (fVar2 == 0.0) {
      if (fVar5 == 0.0) {
        return (float)((uint)param_2 & (uint)param_1);
      }
      return param_2;
    }
    if (fVar5 == 0.0) {
      return param_1;
    }
  }
  fVar6 = param_1;
  fVar1 = param_2;
  if ((uint)fVar2 < (uint)fVar5) {
    fVar6 = param_2;
    fVar1 = param_1;
  }
  uVar8 = (uint)fVar6 & 0x7fffff;
  uVar7 = (uint)fVar1 >> 0x17 & 0xff;
  uVar9 = (uint)fVar6 >> 0x17 & 0xff;
  if (uVar9 == 0) {
    uVar9 = 0x1f;
    if (uVar8 != 0) {
      for (; uVar8 >> uVar9 == 0; uVar9 = uVar9 - 1) {
      }
    }
    uVar9 = (uVar9 ^ 0x1f) + 0x38 & 0x3f;
    uVar8 = uVar8 << ((byte)uVar9 & 0x1f);
    uVar9 = 1 - uVar9;
  }
  uVar10 = (uint)fVar1 & 0x7fffff;
  if (uVar7 == 0) {
    uVar10 = (uint)fVar1 & 0x7fffff;
    uVar7 = 0x1f;
    if (uVar10 != 0) {
      for (; uVar10 >> uVar7 == 0; uVar7 = uVar7 - 1) {
      }
    }
    uVar7 = (uVar7 ^ 0x1f) + 0x38 & 0x3f;
    uVar10 = uVar10 << ((byte)uVar7 & 0x1f);
    uVar7 = 1 - uVar7;
  }
  uVar10 = uVar10 << 3 | 0x4000000;
  uVar7 = uVar9 - uVar7;
  if (uVar7 == 0) {
LAB_14001fbb6:
    uVar3 = uVar10;
  }
  else {
    uVar3 = 1;
    if (uVar7 < 0x20) {
      uVar10 = uVar10 >> ((byte)uVar7 & 0x1f) | (uint)(uVar10 << (-(byte)uVar7 & 0x1f) != 0);
      goto LAB_14001fbb6;
    }
  }
  uVar7 = (uint)fVar6 & 0x80000000;
  uVar8 = uVar8 << 3 | 0x4000000;
  if ((int)((uint)param_2 ^ (uint)param_1) < 0) {
    uVar8 = uVar8 - uVar3;
    if (uVar8 == 0) {
      return 0.0;
    }
    if (uVar8 < 0x4000000) {
      uVar10 = 0x1f;
      if (uVar8 != 0) {
        for (; uVar8 >> uVar10 == 0; uVar10 = uVar10 - 1) {
        }
      }
      iVar4 = (uVar10 ^ 0x1f) - 5;
      uVar8 = uVar8 << ((byte)iVar4 & 0x1f);
      uVar9 = uVar9 - iVar4;
      goto LAB_14001fc71;
    }
  }
  else {
    uVar8 = uVar8 + uVar3;
    if ((uVar8 & 0x8000000) != 0) {
      uVar8 = uVar8 >> 1 | uVar3 & 1;
      uVar9 = uVar9 + 1;
    }
  }
  if (0xfe < (int)uVar9) {
    return (float)(uVar7 | 0x7f800000);
  }
LAB_14001fc71:
  if ((int)uVar9 < 1) {
    fVar2 = (float)(uVar8 >> (4U - (char)uVar9 & 0x1f) | uVar7);
  }
  else {
    uVar9 = ((uVar9 << 0x17 | uVar8 >> 3 & 0x7fffff | uVar7) + 1) - (uint)((uVar8 & 7) < 5);
    fVar2 = (float)(((uVar8 & 7) == 4 & uVar9) + uVar9);
  }
  return fVar2;
}

