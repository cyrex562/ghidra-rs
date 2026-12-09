
longlong FUN_00402d50(void)

{
  byte bVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  undefined1 auVar5 [16];
  float in_XMM0_Da;
  
  if (((byte)DAT_00405110 & 0x20) == 0) {
    auVar5._4_4_ = in_XMM0_Da;
    auVar5._0_4_ = in_XMM0_Da;
    auVar5._8_4_ = in_XMM0_Da;
    auVar5._12_4_ = in_XMM0_Da;
    auVar5 = vcvttps2qq_avx512vl(auVar5);
    return auVar5._0_8_;
  }
  uVar4 = (int)in_XMM0_Da >> 0x1f;
  uVar2 = (int)in_XMM0_Da * 2;
  if (uVar2 < 0x9e000000) {
    return (longlong)(int)in_XMM0_Da;
  }
  if (uVar2 < 0xbe000000) {
    bVar3 = (char)((uint)ABS(in_XMM0_Da) >> 0x17) + 0x42;
    uVar2 = ((uVar2 | 0x1000000) << 7 ^ uVar4) - uVar4;
    bVar1 = bVar3 & 0x1f;
    return CONCAT44(uVar4 << bVar1 | uVar2 >> 0x20 - bVar1,uVar2 << (bVar3 & 0x1f));
  }
  return -0x8000000000000000;
}

