
float2 __cdecl __floatsihf(int param_1)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  float2 in_AX;
  uint uVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  char local_18;
  
  if (param_1 == 0) {
    return in_AX;
  }
  uVar7 = -param_1;
  if (-param_1 < 0) {
    uVar7 = param_1;
  }
  uVar1 = 0x1f;
  if (uVar7 != 0) {
    for (; uVar7 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  uVar3 = (ushort)((uint)param_1 >> 0x10) & 0x8000;
  bVar5 = (byte)uVar1;
  if (bVar5 < 0xb) {
    uVar6 = (ushort)(uVar7 << (10 - bVar5 & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = 0;
    for (; (param_1 & 1U) == 0; param_1 = (uint)param_1 >> 1 | 0x80000000) {
      uVar2 = uVar2 + 1;
    }
    uVar4 = 0x14 - (uVar1 ^ 0x1f) & 0x1f;
    if (0xf < bVar5) {
      return (float2)(uVar3 | 0x7c00);
    }
    uVar6 = ~(ushort)(uVar2 == uVar4) &
            (ushort)(((uVar7 >> (sbyte)uVar4 ^ 0x800) + 1 & 0xffff) >> 1);
  }
  local_18 = (char)(uVar1 ^ 0x1f);
  return (float2)(uVar3 | uVar6 + (ushort)(byte)(0x2e - local_18) * 0x400);
}

