
ulonglong FUN_14002cd40(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  uint in_ECX;
  uint uVar4;
  byte bVar5;
  
  if (in_ECX == 0) {
    return 0;
  }
  uVar1 = 0x1f;
  if (in_ECX != 0) {
    for (; in_ECX >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  bVar5 = (byte)uVar1;
  if (bVar5 < 0xb) {
    uVar3 = (ushort)(in_ECX << (10 - bVar5 & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = 0;
    for (uVar4 = in_ECX; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
      uVar2 = uVar2 + 1;
    }
    uVar4 = 0x14 - (uVar1 ^ 0x1f) & 0x1f;
    if (0xf < bVar5) {
      return param_1 & 0xffffffffffff0000 | 0x7c00;
    }
    uVar3 = ~(ushort)(uVar2 == uVar4) &
            (ushort)(((in_ECX >> (sbyte)uVar4 ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return param_1 & 0xffffffffffff0000 |
         (ulonglong)(ushort)(uVar3 + (ushort)(byte)(0x2e - (char)(uVar1 ^ 0x1f)) * 0x400);
}

