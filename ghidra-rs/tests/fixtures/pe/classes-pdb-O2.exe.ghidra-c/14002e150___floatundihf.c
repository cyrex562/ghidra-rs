
float2 __cdecl __floatundihf(ulong64 param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  byte bVar3;
  float2 in_AX;
  
  if (param_1 == 0) {
    return in_AX;
  }
  lVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  bVar3 = (byte)lVar1;
  if (10 < bVar3) {
    for (uVar2 = param_1; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x8000000000000000) {
    }
    if (0xf < bVar3) {
      return (float2)(param_1 >> (0x34 - (bVar3 ^ 0x3f) & 0x3f));
    }
  }
  return (float2)((ushort)(byte)(0x4e - (bVar3 ^ 0x3f)) << 10);
}

