
ulonglong FUN_140023920(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  ushort uVar5;
  ulonglong uVar6;
  byte bVar7;
  ulonglong in_XMM0_Qa;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar6 = -param_1;
  if ((longlong)-param_1 < 0) {
    uVar6 = param_1;
  }
  uVar1 = 0x3f;
  if (uVar6 != 0) {
    for (; uVar6 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  bVar7 = (byte)uVar1;
  uVar3 = (ushort)((uint)(param_1 >> 0x3f) << 0xf);
  if (bVar7 < 0xb) {
    uVar5 = (ushort)((int)uVar6 << (10 - bVar7 & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = 0;
    for (; (param_1 & 1) == 0; param_1 = param_1 >> 1 | 0x8000000000000000) {
      uVar2 = uVar2 + 1;
    }
    uVar4 = 0x34U - (int)(uVar1 ^ 0x3f) & 0x3f;
    if (0xf < bVar7) {
      return in_XMM0_Qa & 0xffffffffffff0000 | (ulonglong)(uVar3 | 0x7c00);
    }
    uVar5 = ~(ushort)(uVar2 == uVar4) &
            (ushort)((((uint)(uVar6 >> (sbyte)uVar4) ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return in_XMM0_Qa & 0xffffffffffff0000 |
         (ulonglong)(ushort)(uVar3 | uVar5 + (ushort)(byte)(0x4e - (char)(uVar1 ^ 0x3f)) * 0x400);
}

