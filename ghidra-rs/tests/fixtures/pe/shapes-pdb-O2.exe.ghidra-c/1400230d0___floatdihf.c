
float2 __cdecl __floatdihf(long64 param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ushort uVar3;
  float2 in_AX;
  uint uVar4;
  ushort uVar5;
  ulonglong uVar6;
  byte bVar7;
  
  if (param_1 == 0) {
    return in_AX;
  }
  uVar6 = -param_1;
  if (-param_1 < 0) {
    uVar6 = param_1;
  }
  uVar1 = 0x3f;
  if (uVar6 != 0) {
    for (; uVar6 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  bVar7 = (byte)uVar1;
  uVar3 = (ushort)((uint)((ulonglong)param_1 >> 0x3f) << 0xf);
  if (bVar7 < 0xb) {
    uVar5 = (ushort)((int)uVar6 << (10 - bVar7 & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = 0;
    for (; (param_1 & 1U) == 0; param_1 = (ulonglong)param_1 >> 1 | 0x8000000000000000) {
      uVar2 = uVar2 + 1;
    }
    uVar4 = 0x34U - (int)(uVar1 ^ 0x3f) & 0x3f;
    if (0xf < bVar7) {
      return (float2)(uVar3 | 0x7c00);
    }
    uVar5 = ~(ushort)(uVar2 == uVar4) &
            (ushort)((((uint)(uVar6 >> (sbyte)uVar4) ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return (float2)(uVar3 | uVar5 + (ushort)(byte)(0x4e - (char)(uVar1 ^ 0x3f)) * 0x400);
}

