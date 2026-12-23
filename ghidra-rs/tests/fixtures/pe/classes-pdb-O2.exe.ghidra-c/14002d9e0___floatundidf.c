
double __cdecl __floatundidf(ulong64 param_1)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  if ((byte)uVar1 < 0x35) {
    uVar4 = param_1 << (0x34 - (byte)uVar1 & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar2 = 0;
    for (uVar4 = param_1; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x8000000000000000) {
      uVar2 = uVar2 + 1;
    }
    uVar3 = 10 - ((uint)uVar1 ^ 0x3f) & 0x3f;
    uVar4 = ~(ulonglong)(uVar2 == uVar3) & (param_1 >> (sbyte)uVar3 ^ 0x20000000000000) + 1 >> 1;
  }
  return (double)(((uVar1 & 0xff) << 0x34) + 0x3ff0000000000000 + uVar4);
}

