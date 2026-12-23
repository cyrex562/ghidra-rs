
float __cdecl __floatunsisf(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar1 = 0x1f;
  if (param_1 != 0) {
    for (; param_1 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  if ((byte)uVar1 < 0x18) {
    uVar2 = param_1 << (0x17 - (byte)uVar1 & 0x1f) ^ 0x800000;
  }
  else {
    uVar2 = 0;
    for (uVar3 = param_1; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
      uVar2 = uVar2 + 1;
    }
    uVar3 = 7 - (uVar1 ^ 0x1f) & 0x1f;
    uVar2 = ~(uint)(uVar2 == uVar3) & (param_1 >> (sbyte)uVar3 ^ 0x1000000) + 1 >> 1;
  }
  return (float)(uVar2 + (uVar1 & 0xff) * 0x800000 + 0x3f800000);
}

