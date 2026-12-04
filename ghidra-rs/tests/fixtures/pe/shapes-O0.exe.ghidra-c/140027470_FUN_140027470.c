
ulonglong FUN_140027470(void)

{
  longlong lVar1;
  ulonglong uVar2;
  byte bVar3;
  ulonglong uVar4;
  undefined1 in_XMM0 [16];
  
  uVar4 = in_XMM0._0_8_;
  uVar2 = uVar4 & 0x7fffffffffffffff;
  if ((uint)(uVar2 + 0xfff0000000000000 >> 0x35) < 0x3ff) {
    uVar2 = uVar2 >> 4;
    uVar4 = uVar4 << 0x3c;
  }
  else if ((uint)(uVar2 >> 0x34) < 0x7ff) {
    if (uVar2 == 0) {
      uVar4 = 0;
      uVar2 = 0;
    }
    else {
      lVar1 = 0x3f;
      if (uVar2 != 0) {
        for (; uVar2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      bVar3 = ((byte)lVar1 ^ 0x3f) + 0x31;
      uVar2 = uVar2 << (bVar3 & 0x3f);
      if ((bVar3 & 0x40) != 0) {
        uVar2 = 0;
      }
      uVar4 = uVar2;
    }
  }
  else {
    uVar2 = uVar2 >> 4;
    uVar4 = uVar4 << 0x3c;
  }
  movmskpd((int)uVar2,in_XMM0);
  return uVar4;
}

