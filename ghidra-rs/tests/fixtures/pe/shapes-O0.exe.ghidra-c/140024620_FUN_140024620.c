
ulonglong FUN_140024620(uint param_1)

{
  ulonglong uVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  
  uVar5 = param_1 >> 0x17 & 0xff;
  uVar1 = 0;
  if ((0x7e < uVar5 && -1 < (int)param_1) && (uVar1 = 0xffffffffffffffff, uVar5 != 0xff)) {
    uVar4 = param_1 & 0x7fffff | 0x800000;
    cVar2 = (char)(param_1 >> 0x17);
    if (uVar5 < 0x96) {
      uVar1 = (ulonglong)(uVar4 >> (0x16U - cVar2 & 0x1f));
    }
    else {
      bVar3 = cVar2 + 0x6a;
      uVar1 = (ulonglong)uVar4 << (bVar3 & 0x3f);
      if ((bVar3 & 0x40) != 0) {
        uVar1 = 0;
      }
    }
  }
  return uVar1;
}

