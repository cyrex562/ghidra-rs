
double __cdecl __floatdidf(long64 param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar5 = -param_1;
  if (-param_1 < 0) {
    uVar5 = param_1;
  }
  uVar3 = param_1 & 0x8000000000000000;
  uVar1 = 0x3f;
  if (uVar5 != 0) {
    for (; uVar5 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  if ((byte)uVar1 < 0x35) {
    uVar5 = uVar5 << (0x34 - (byte)uVar1 & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar2 = 0;
    for (; (param_1 & 1U) == 0; param_1 = (ulonglong)param_1 >> 1 | 0x8000000000000000) {
      uVar2 = uVar2 + 1;
    }
    uVar4 = 10 - ((uint)uVar1 ^ 0x3f) & 0x3f;
    uVar5 = ~(ulonglong)(uVar2 == uVar4) & (uVar5 >> (sbyte)uVar4 ^ 0x20000000000000) + 1 >> 1;
  }
  return (double)(((uVar1 & 0xff) << 0x34) + 0x3ff0000000000000 + uVar5 | uVar3);
}

