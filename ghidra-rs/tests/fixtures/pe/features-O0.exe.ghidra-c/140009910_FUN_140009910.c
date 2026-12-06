
ulonglong FUN_140009910(ulonglong param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = FUN_140028290();
  uVar2 = uVar3 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    bVar1 = 1;
    if (0x7e < uVar2) {
      bVar1 = (char)(uVar3 >> 0x17) + 0x8a;
    }
    uVar2 = 0xffffffff >> (bVar1 & 0x1f);
    if ((uVar2 & uVar3) != 0) {
      param_1 = FUN_1400275e0((ulonglong)(~uVar2 & uVar3));
    }
  }
  return param_1;
}

