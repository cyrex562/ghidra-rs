
float __cdecl __floatundisf(ulong64 param_1)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  float fVar7;
  
  if (param_1 == 0) {
    fVar7 = 0.0;
  }
  else {
    iVar1 = 0x1f;
    if ((uint)param_1 != 0) {
      for (; (uint)param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar5 = (byte)iVar1 ^ 0x1f | 0x20;
    if (param_1._4_4_ != 0) {
      bVar5 = (byte)iVar2 ^ 0x1f;
    }
    if ((bVar5 ^ 0x3f) < 0x18) {
      uVar3 = (uint)param_1 << (0x17 - (bVar5 ^ 0x3f) & 0x1f) ^ 0x800000;
    }
    else {
      iVar1 = 0;
      for (uVar3 = param_1._4_4_; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        iVar1 = iVar1 + 1;
      }
      uVar3 = 0;
      for (uVar6 = (uint)param_1; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x80000000) {
        uVar3 = uVar3 + 1;
      }
      uVar6 = iVar1 + 0x20;
      if ((uint)param_1 != 0) {
        uVar6 = uVar3;
      }
      bVar4 = 0x27 - bVar5;
      uVar3 = param_1._4_4_ >> (bVar4 & 0x1f);
      if ((bVar4 & 0x20) == 0) {
        uVar3 = (uint)param_1 >> (bVar4 & 0x1f) | param_1._4_4_ << 0x20 - (bVar4 & 0x1f);
      }
      uVar3 = ~(uint)((bVar4 & 0x3f) == uVar6) & (uVar3 ^ 0x1000000) + 1 >> 1;
    }
    fVar7 = (float)((uint)((ushort)((ushort)bVar5 << 8 ^ 0x3f00) >> 8) * 0x800000 + 0x3f800000 +
                   uVar3);
  }
  return fVar7;
}

