
float2 __cdecl __mulhf3(float2 param_1,float2 param_2)

{
  short sVar1;
  float2 fVar2;
  float2 fVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  ushort uVar7;
  int iVar8;
  float2 fVar9;
  float2 fVar10;
  uint uVar11;
  uint uVar12;
  int local_1c;
  
  uVar4 = (ushort)param_1 >> 10 & 0x1f;
  fVar3 = (float2)uVar4;
  uVar6 = (ushort)param_2 >> 10 & 0x1f;
  uVar11 = (ushort)param_1 & 0x3ff;
  uVar12 = (ushort)param_2 & 0x3ff;
  if ((ushort)((short)uVar6 - 0x1fU) < 0xffe2 || (ushort)((short)fVar3 - 0x1fU) < 0xffe2) {
    fVar10 = ABS(param_1);
    if (0x7c00 < (ushort)fVar10) {
      return fVar3;
    }
    fVar2 = ABS(param_2);
    fVar9 = ABS(param_2);
    if (0x7c00 < (ushort)fVar9) {
      return fVar3;
    }
    if ((fVar10 == FLOAT_UNKNOWN) || (fVar2 = fVar10, fVar9 == FLOAT_UNKNOWN)) {
      if (fVar2 == FLOAT_UNKNOWN) {
        return fVar3;
      }
      goto LAB_0042752d;
    }
    if (fVar10 == FLOAT_UNKNOWN) {
      return fVar3;
    }
    if (ABS(param_2) == FLOAT_UNKNOWN) {
      return fVar3;
    }
    if ((ushort)fVar10 < 0x400) {
      sVar1 = 0xf;
      uVar7 = (ushort)uVar11;
      if (uVar7 != 0) {
        for (; uVar7 >> sVar1 == 0; sVar1 = sVar1 + -1) {
        }
      }
      bVar5 = 0x1f;
      if (uVar7 != 0) {
        bVar5 = (byte)sVar1;
      }
      bVar5 = (bVar5 ^ 0xf) + 0x1b;
      uVar11 = uVar11 << (bVar5 & 0x1f);
      local_1c = 1 - (bVar5 & 0x1f);
    }
    else {
      local_1c = 0;
    }
    if ((ushort)fVar9 < 0x400) {
      sVar1 = 0xf;
      uVar7 = (ushort)uVar12;
      if (uVar7 != 0) {
        for (; uVar7 >> sVar1 == 0; sVar1 = sVar1 + -1) {
        }
      }
      bVar5 = 0x1f;
      if (uVar7 != 0) {
        bVar5 = (byte)sVar1;
      }
      bVar5 = (bVar5 ^ 0xf) + 0x1b;
      uVar12 = uVar12 << (bVar5 & 0x1f);
      local_1c = (local_1c - (bVar5 & 0x1f)) + 1;
    }
  }
  else {
    local_1c = 0;
  }
  uVar12 = ((uVar12 & 0x7ff) << 5 | 0x8000) * (uVar11 & 0xffff | 0x400);
  uVar11 = uVar12 >> 0x10;
  iVar8 = local_1c + -0xf + uVar6 + uVar4;
  if ((uVar11 & 0x400) == 0) {
    uVar11 = (uint)(ushort)((short)(uVar12 >> 0x10) << 1 | (ushort)uVar12 >> 0xf);
    uVar12 = uVar12 * 2;
  }
  else {
    iVar8 = iVar8 + 1;
  }
  if (iVar8 < 0x1f) {
    if (iVar8 < 1) {
      if (0xf < 1U - iVar8) {
        return fVar3;
      }
      bVar5 = (byte)(1U - iVar8);
      uVar7 = (ushort)(uVar11 >> (bVar5 & 0x1f));
      uVar12 = (uint)((short)(uVar12 << (-bVar5 & 0xf)) != 0) |
               (uVar12 & 0xffff) >> (bVar5 & 0x1f) | uVar11 << (-bVar5 & 0xf);
    }
    else {
      uVar7 = (ushort)(iVar8 << 10) | (ushort)uVar11 & 0x3ff;
    }
    uVar7 = (uVar7 + 1) - (ushort)((uVar12 & 0xffff) < 0x8001);
    return (float2)(((uVar12 & 0xffff) == 0x8000 & uVar7) + uVar7);
  }
LAB_0042752d:
  return (float2)(((ushort)param_2 ^ (ushort)param_1) & 0x8000 | 0x7c00);
}

