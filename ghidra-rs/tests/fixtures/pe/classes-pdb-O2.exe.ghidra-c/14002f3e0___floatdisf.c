
float __cdecl __floatdisf(long64 param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0.0;
  }
  uVar4 = -param_1;
  if (-param_1 < 0) {
    uVar4 = param_1;
  }
  uVar2 = (ulonglong)param_1 >> 0x20;
  lVar1 = 0x3f;
  if (uVar4 != 0) {
    for (; uVar4 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  if ((byte)lVar1 < 0x18) {
    uVar3 = (int)uVar4 << (0x17 - (byte)lVar1 & 0x1f) ^ 0x800000;
  }
  else {
    uVar3 = 0;
    for (; (param_1 & 1U) == 0; param_1 = (ulonglong)param_1 >> 1 | 0x8000000000000000) {
      uVar3 = uVar3 + 1;
    }
    uVar5 = 0x27 - ((uint)lVar1 ^ 0x3f) & 0x3f;
    uVar3 = ~(uint)(uVar3 == uVar5) & ((uint)(uVar4 >> (sbyte)uVar5) ^ 0x1000000) + 1 >> 1;
  }
  return (float)(uVar3 + ((uint)lVar1 & 0xff) * 0x800000 + 0x3f800000 | (uint)uVar2 & 0x80000000);
}

