
float __cdecl __mulsf3(float param_1,float param_2)

{
  float fVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  int iVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  uint uVar11;
  ulonglong uVar12;
  uint uVar13;
  int iVar14;
  
  uVar2 = (uint)param_1 >> 0x17 & 0xff;
  uVar6 = (uint)param_2 >> 0x17 & 0xff;
  fVar10 = (float)(((uint)param_2 ^ (uint)param_1) & 0x80000000);
  uVar13 = (uint)param_1 & 0x7fffff;
  uVar11 = (uint)param_2 & 0x7fffff;
  iVar14 = 0;
  if (uVar6 - 0xff < 0xffffff02 || uVar2 - 0xff < 0xffffff02) {
    fVar9 = ABS(param_1);
    if (0x7f800000 < (uint)fVar9) {
      return (float)((uint)param_1 | 0x400000);
    }
    fVar8 = ABS(param_2);
    if (0x7f800000 < (uint)fVar8) {
      return (float)((uint)param_2 | 0x400000);
    }
    fVar1 = fVar8;
    if ((fVar9 == INFINITY) || (fVar1 = fVar9, fVar8 == INFINITY)) {
      if (fVar1 == 0.0) {
        return NAN;
      }
      goto LAB_14001eb79;
    }
    if (fVar9 == 0.0) {
      return fVar10;
    }
    if (fVar8 == 0.0) {
      return fVar10;
    }
    iVar14 = 0;
    if ((uint)fVar9 < 0x800000) {
      uVar4 = 0x1f;
      if (uVar13 != 0) {
        for (; uVar13 >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar4 = (uVar4 ^ 0x1f) + 0x38 & 0x3f;
      uVar13 = uVar13 << ((byte)uVar4 & 0x1f);
      iVar14 = 1 - uVar4;
    }
    if ((uint)fVar8 < 0x800000) {
      uVar4 = 0x1f;
      if (uVar11 != 0) {
        for (; uVar11 >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar4 = (uVar4 ^ 0x1f) + 0x38 & 0x3f;
      uVar11 = uVar11 << ((byte)uVar4 & 0x1f);
      iVar14 = (iVar14 - uVar4) + 1;
    }
  }
  uVar12 = (ulonglong)(uVar11 << 8 | 0x80000000) * (ulonglong)(uVar13 | 0x800000);
  uVar11 = (uint)(uVar12 >> 0x20);
  iVar14 = iVar14 + uVar2 + uVar6;
  iVar7 = iVar14 + -0x7f;
  if ((uVar12 >> 0x20 & 0x800000) == 0) {
    uVar11 = uVar11 << 1 | (uint)uVar12 >> 0x1f;
    uVar12 = (ulonglong)((uint)uVar12 * 2);
  }
  else {
    iVar7 = iVar14 + -0x7e;
  }
  if (iVar7 < 0xff) {
    uVar2 = (uint)uVar12;
    if (iVar7 < 1) {
      if (0x1f < 1U - iVar7) {
        return fVar10;
      }
      bVar5 = (char)iVar7 - 1;
      bVar3 = (byte)(1U - iVar7);
      uVar6 = uVar11 >> (bVar3 & 0x1f);
      uVar2 = (uint)(uVar2 << (bVar5 & 0x1f) != 0) |
              uVar2 >> (bVar3 & 0x1f) | uVar11 << (bVar5 & 0x1f);
    }
    else {
      uVar6 = iVar7 << 0x17 | uVar11 & 0x7fffff;
    }
    uVar6 = (uVar6 + 1) - (uint)(uVar2 < 0x80000001);
    return (float)((SBORROW4(0,uVar2) & uVar6) + uVar6 | (uint)fVar10);
  }
LAB_14001eb79:
  return (float)((uint)fVar10 | 0x7f800000);
}

