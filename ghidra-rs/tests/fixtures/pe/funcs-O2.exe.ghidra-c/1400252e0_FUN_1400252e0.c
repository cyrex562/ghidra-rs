
ulonglong FUN_1400252e0(uint param_1)

{
  ulonglong uVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  uVar6 = param_1 >> 0x17 & 0xff;
  uVar1 = 0;
  if (0x7e < uVar6) {
    if (uVar6 - 0xfe < 0xffffff81) {
      uVar1 = -(ulonglong)(-1 < (int)param_1);
    }
    else {
      uVar4 = param_1 & 0x7fffff | 0x800000;
      cVar2 = (char)(param_1 >> 0x17);
      if (uVar6 < 0x96) {
        uVar5 = (ulonglong)(uVar4 >> (0x16U - cVar2 & 0x1f));
      }
      else {
        bVar3 = cVar2 + 0x6a;
        uVar5 = (ulonglong)uVar4 << (bVar3 & 0x3f);
        if ((bVar3 & 0x40) != 0) {
          uVar5 = 0;
        }
      }
      uVar1 = -uVar5;
      if (-1 < (int)param_1) {
        uVar1 = uVar5;
      }
    }
  }
  return uVar1;
}

