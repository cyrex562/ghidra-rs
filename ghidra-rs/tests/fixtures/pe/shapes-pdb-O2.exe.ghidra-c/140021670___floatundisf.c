
float __cdecl __floatundisf(ulong64 param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  
  if (param_1 == 0) {
    return 0.0;
  }
  lVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  if ((byte)lVar1 < 0x18) {
    uVar3 = (int)param_1 << (0x17 - (byte)lVar1 & 0x1f) ^ 0x800000;
  }
  else {
    uVar3 = 0;
    for (uVar2 = param_1; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x8000000000000000) {
      uVar3 = uVar3 + 1;
    }
    uVar4 = 0x27 - ((uint)lVar1 ^ 0x3f) & 0x3f;
    uVar3 = ~(uint)(uVar3 == uVar4) & ((uint)(param_1 >> (sbyte)uVar4) ^ 0x1000000) + 1 >> 1;
  }
  return (float)(uVar3 + ((uint)lVar1 & 0xff) * 0x800000 + 0x3f800000);
}

