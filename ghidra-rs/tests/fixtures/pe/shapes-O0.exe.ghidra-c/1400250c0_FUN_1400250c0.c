
ulonglong FUN_1400250c0(ulonglong *param_1)

{
  ulonglong uVar1;
  byte bVar2;
  char cVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  uVar1 = param_1[1];
  uVar6 = (ushort)(uVar1 >> 0x30) & 0x7fff;
  uVar4 = 0;
  if (0x3ffe < uVar6) {
    if (uVar6 - 0x407e < 0xffffff81) {
      uVar4 = 0xffffffffffffffff - ((longlong)uVar1 >> 0x3f);
    }
    else {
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
      uVar4 = -uVar5;
      if (-1 < (longlong)uVar1) {
        uVar4 = uVar5;
      }
    }
  }
  return uVar4;
}

