
float __cdecl __floatdisf(long64 param_1)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  uint uVar4;
  float fVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  
  if (param_1 == 0) {
    fVar5 = 0.0;
  }
  else {
    uVar4 = (int)param_1._4_4_ >> 0x1f;
    uVar7 = ((uint)param_1 ^ uVar4) - uVar4;
    uVar9 = ((param_1._4_4_ ^ uVar4) - uVar4) - (uint)(((uint)param_1 ^ uVar4) < uVar4);
    uVar4 = param_1._4_4_ & 0x80000000;
    iVar1 = 0x1f;
    if (uVar9 != 0) {
      for (; uVar9 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (uVar7 != 0) {
      for (; uVar7 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar3 = (byte)iVar2 ^ 0x1f | 0x20;
    if (uVar9 != 0) {
      bVar3 = (byte)iVar1 ^ 0x1f;
    }
    if ((bVar3 ^ 0x3f) < 0x18) {
      uVar7 = uVar7 << (0x17 - (bVar3 ^ 0x3f) & 0x1f) ^ 0x800000;
    }
    else {
      iVar1 = 0;
      for (; (param_1._4_4_ & 1) == 0; param_1._4_4_ = param_1._4_4_ >> 1 | 0x80000000) {
        iVar1 = iVar1 + 1;
      }
      uVar10 = 0;
      for (uVar8 = (uint)param_1; (uVar8 & 1) == 0; uVar8 = uVar8 >> 1 | 0x80000000) {
        uVar10 = uVar10 + 1;
      }
      uVar8 = iVar1 + 0x20;
      if ((uint)param_1 != 0) {
        uVar8 = uVar10;
      }
      bVar6 = 0x27 - bVar3;
      uVar10 = uVar9 >> (bVar6 & 0x1f);
      if ((bVar6 & 0x20) == 0) {
        uVar10 = uVar7 >> (bVar6 & 0x1f) | uVar9 << 0x20 - (bVar6 & 0x1f);
      }
      uVar7 = ~(uint)((bVar6 & 0x3f) == uVar8) & (uVar10 ^ 0x1000000) + 1 >> 1;
    }
    fVar5 = (float)((uint)((ushort)((ushort)bVar3 << 8 ^ 0x3f00) >> 8) * 0x800000 + 0x3f800000 +
                    uVar7 | uVar4);
  }
  return fVar5;
}

