
ulonglong FUN_1400257b0(void)

{
  ushort uVar1;
  byte bVar2;
  ushort uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined1 in_XMM0 [16];
  
  uVar1 = in_XMM0._0_2_;
  uVar3 = uVar1 >> 10 & 0x1f;
  uVar6 = 0;
  if (0xe < uVar3) {
    if (uVar3 == 0x1f) {
      uVar6 = -(ulonglong)(-1 < (short)uVar1);
    }
    else {
      uVar5 = uVar1 & 0x3ff | 0x400;
      if (uVar3 < 0x19) {
        uVar4 = (ulonglong)(uVar5 >> (9 - (in_XMM0[1] >> 2) & 0xf));
      }
      else {
        bVar2 = (char)uVar3 + 0x67;
        uVar4 = (ulonglong)uVar5 << (bVar2 & 0x3f);
        if ((bVar2 & 0x40) != 0) {
          uVar4 = 0;
        }
      }
      uVar6 = -uVar4;
      if (-1 < (short)uVar1) {
        uVar6 = uVar4;
      }
    }
  }
  return uVar6;
}

