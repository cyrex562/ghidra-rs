
ulonglong FUN_140021010(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  uint in_ECX;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  byte bVar7;
  
  if (in_ECX == 0) {
    return 0;
  }
  uVar6 = -in_ECX;
  if ((int)-in_ECX < 0) {
    uVar6 = in_ECX;
  }
  uVar3 = (ushort)(in_ECX >> 0x10) & 0x8000;
  uVar1 = 0x1f;
  if (uVar6 != 0) {
    for (; uVar6 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  bVar7 = (byte)uVar1;
  if (bVar7 < 0xb) {
    uVar5 = (ushort)(uVar6 << (10 - bVar7 & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = 0;
    for (; (in_ECX & 1) == 0; in_ECX = in_ECX >> 1 | 0x80000000) {
      uVar2 = uVar2 + 1;
    }
    uVar4 = 0x14 - (uVar1 ^ 0x1f) & 0x1f;
    if (0xf < bVar7) {
      return param_1 & 0xffffffffffff0000 | (ulonglong)(uVar3 | 0x7c00);
    }
    uVar5 = ~(ushort)(uVar2 == uVar4) &
            (ushort)(((uVar6 >> (sbyte)uVar4 ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return param_1 & 0xffffffffffff0000 |
         (ulonglong)(ushort)(uVar3 | uVar5 + (ushort)(byte)(0x2e - (char)(uVar1 ^ 0x1f)) * 0x400);
}

