
ulonglong FUN_140025980(void)

{
  ushort uVar1;
  byte bVar2;
  ulonglong uVar3;
  ushort uVar4;
  undefined1 in_XMM0 [16];
  
  uVar4 = in_XMM0._0_2_;
  uVar1 = uVar4 >> 10 & 0x1f;
  uVar3 = 0;
  if ((0xe < uVar1 && -1 < (short)uVar4) && (uVar3 = 0xffffffffffffffff, uVar1 != 0x1f)) {
    uVar4 = uVar4 & 0x3ff | 0x400;
    bVar2 = in_XMM0[1] >> 2;
    if (uVar1 < 0x19) {
      uVar3 = (ulonglong)(uVar4 >> (9 - bVar2 & 0xf));
    }
    else {
      bVar2 = bVar2 + 0x67;
      uVar3 = (ulonglong)uVar4 << (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar3 = 0;
      }
    }
  }
  return uVar3;
}

