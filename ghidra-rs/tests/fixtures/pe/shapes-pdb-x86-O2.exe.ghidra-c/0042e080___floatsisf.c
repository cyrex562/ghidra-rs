
float __cdecl __floatsisf(int param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  float fVar4;
  uint uVar5;
  uint uVar6;
  
  if (param_1 == 0) {
    fVar4 = 0.0;
  }
  else {
    uVar3 = -param_1;
    if (-param_1 < 0) {
      uVar3 = param_1;
    }
    uVar6 = param_1 & 0x80000000;
    uVar1 = 0x1f;
    if (uVar3 != 0) {
      for (; uVar3 >> uVar1 == 0; uVar1 = uVar1 - 1) {
      }
    }
    if ((byte)uVar1 < 0x18) {
      uVar3 = uVar3 << (0x17 - (byte)uVar1 & 0x1f) ^ 0x800000;
    }
    else {
      uVar2 = 0;
      for (; (param_1 & 1U) == 0; param_1 = (uint)param_1 >> 1 | 0x80000000) {
        uVar2 = uVar2 + 1;
      }
      uVar5 = 7 - (uVar1 ^ 0x1f) & 0x1f;
      uVar3 = (uVar3 >> (sbyte)uVar5 ^ 0x1000000) + 1 >> 1 & ~(uint)(uVar2 == uVar5);
    }
    fVar4 = (float)((uVar1 & 0xff) * 0x800000 + 0x3f800000 + uVar3 | uVar6);
  }
  return fVar4;
}

