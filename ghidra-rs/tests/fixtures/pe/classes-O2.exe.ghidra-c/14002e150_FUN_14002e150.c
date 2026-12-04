
ulonglong FUN_14002e150(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  ushort uVar4;
  uint uVar5;
  ulonglong in_RCX;
  byte bVar6;
  
  if (in_RCX == 0) {
    return 0;
  }
  uVar1 = 0x3f;
  if (in_RCX != 0) {
    for (; in_RCX >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  bVar6 = (byte)uVar1;
  if (bVar6 < 0xb) {
    uVar4 = (ushort)((int)in_RCX << (10 - bVar6 & 0x1f)) ^ 0x400;
  }
  else {
    uVar2 = 0;
    for (uVar3 = in_RCX; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x8000000000000000) {
      uVar2 = uVar2 + 1;
    }
    uVar5 = 0x34U - (int)(uVar1 ^ 0x3f) & 0x3f;
    if (0xf < bVar6) {
      return param_1 & 0xffffffffffff0000 | 0x7c00;
    }
    uVar4 = ~(ushort)(uVar2 == uVar5) &
            (ushort)((((uint)(in_RCX >> (sbyte)uVar5) ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return param_1 & 0xffffffffffff0000 |
         (ulonglong)(ushort)(uVar4 + (ushort)(byte)(0x4e - (char)(uVar1 ^ 0x3f)) * 0x400);
}

