
float __cdecl __mulsf3(float param_1,float param_2)

{
  ulonglong uVar1;
  float fVar2;
  float fVar3;
  uint uVar4;
  byte bVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  float fVar9;
  float fVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  
  uVar11 = (uint)param_1 & 0x7fffff;
  uVar12 = (uint)param_1 >> 0x17 & 0xff;
  fVar3 = (float)(((uint)param_2 ^ (uint)param_1) & 0x80000000);
  uVar4 = (uint)param_2 & 0x7fffff;
  uVar13 = (uint)param_2 >> 0x17 & 0xff;
  iVar14 = 0;
  if (uVar13 - 0xff < 0xffffff02 || uVar12 - 0xff < 0xffffff02) {
    fVar10 = ABS(param_1);
    if (0x7f800000 < (uint)fVar10) {
      return (float)((uint)param_1 | 0x400000);
    }
    fVar9 = ABS(param_2);
    if (0x7f800000 < (uint)fVar9) {
      return (float)((uint)param_2 | 0x400000);
    }
    fVar2 = fVar9;
    if ((fVar10 == INFINITY) || (fVar2 = fVar10, fVar9 == INFINITY)) {
      if (fVar2 == 0.0) {
        return NAN;
      }
      goto LAB_00428be7;
    }
    if (fVar10 == 0.0) {
      return fVar3;
    }
    if (fVar9 == 0.0) {
      return fVar3;
    }
    iVar14 = 0;
    if ((uint)fVar10 < 0x800000) {
      uVar7 = 0x1f;
      if (uVar11 != 0) {
        for (; uVar11 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      uVar8 = 0x3f;
      if (uVar11 != 0) {
        uVar8 = uVar7;
      }
      uVar7 = (uVar8 ^ 0x1f) + 0x38 & 0x3f;
      uVar11 = uVar11 << ((byte)uVar7 & 0x1f);
      iVar14 = 1 - uVar7;
    }
    if ((uint)fVar9 < 0x800000) {
      uVar7 = 0x1f;
      if (uVar4 != 0) {
        for (; uVar4 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      uVar8 = 0x3f;
      if (uVar4 != 0) {
        uVar8 = uVar7;
      }
      uVar7 = (uVar8 ^ 0x1f) + 0x38 & 0x3f;
      uVar4 = uVar4 << ((byte)uVar7 & 0x1f);
      iVar14 = (iVar14 - uVar7) + 1;
    }
  }
  uVar1 = (ulonglong)(uVar4 << 8 | 0x80000000) * (ulonglong)(uVar11 | 0x800000);
  iVar14 = iVar14 + -0x7f + uVar12 + uVar13;
  if ((uVar1 & 0x80000000000000) == 0) {
    uVar1 = CONCAT44((int)(uVar1 >> 0x20) << 1 | (uint)uVar1 >> 0x1f,(uint)uVar1 * 2);
  }
  else {
    iVar14 = iVar14 + 1;
  }
  if (iVar14 < 0xff) {
    uVar11 = (uint)(uVar1 >> 0x20);
    uVar4 = (uint)uVar1;
    if (iVar14 < 1) {
      if (0x1f < 1U - iVar14) {
        return fVar3;
      }
      bVar5 = (char)iVar14 - 1;
      bVar6 = (byte)(1U - iVar14);
      uVar12 = uVar11 >> (bVar6 & 0x1f);
      uVar4 = (uint)(uVar4 << (bVar5 & 0x1f) != 0) |
              uVar4 >> (bVar6 & 0x1f) | uVar11 << (bVar5 & 0x1f);
    }
    else {
      uVar12 = iVar14 << 0x17 | uVar11 & 0x7fffff;
    }
    uVar11 = (uVar12 + 1) - (uint)(uVar4 < 0x80000001);
    return (float)((SBORROW4(0,uVar4) & uVar11) + uVar11 | (uint)fVar3);
  }
LAB_00428be7:
  return (float)((uint)fVar3 | 0x7f800000);
}

