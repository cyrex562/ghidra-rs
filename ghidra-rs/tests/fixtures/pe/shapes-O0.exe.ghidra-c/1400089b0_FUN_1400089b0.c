
ulonglong FUN_1400089b0(ulonglong param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = FUN_140027330();
  uVar2 = uVar3 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    bVar1 = 1;
    if (0x7e < uVar2) {
      bVar1 = (char)(uVar3 >> 0x17) + 0x8a;
    }
    uVar2 = 0xffffffff >> (bVar1 & 0x1f);
    if ((uVar2 & uVar3) != 0) {
      param_1 = FUN_140026680((ulonglong)(~uVar2 & uVar3));
    }
  }
  return param_1;
}

