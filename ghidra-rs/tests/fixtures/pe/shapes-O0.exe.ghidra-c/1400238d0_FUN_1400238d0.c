
ulonglong FUN_1400238d0(ulonglong *param_1)

{
  ulonglong uVar1;
  byte bVar2;
  char cVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  uVar1 = param_1[1];
  uVar6 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  uVar5 = 0;
  if ((0x3ffe < uVar6 && -1 < (longlong)uVar1) &&
     (uVar5 = 0xffffffffffffffff, 0xffffff7f < uVar6 - 0x407f)) {
    uVar4 = uVar1 & 0xffffffffffff | 0x1000000000000;
    cVar3 = (char)(uVar1 >> 0x30);
    if (uVar6 < 0x406f) {
      bVar2 = 0x6f - cVar3;
      uVar5 = uVar4 >> (bVar2 & 0x3f);
      if ((bVar2 & 0x40) == 0) {
        uVar5 = *param_1 >> (bVar2 & 0x3f) | uVar4 << 0x40 - (bVar2 & 0x3f);
      }
    }
    else {
      bVar2 = cVar3 + 0x11;
      uVar5 = *param_1 << (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar5 = 0;
      }
    }
  }
  return uVar5;
}

