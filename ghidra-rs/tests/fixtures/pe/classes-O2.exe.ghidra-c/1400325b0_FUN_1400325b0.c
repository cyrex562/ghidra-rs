
ulonglong FUN_1400325b0(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  char cVar4;
  uint uVar5;
  
  uVar1 = param_1 >> 0x17 & 0xff;
  if (uVar1 < 0x7f) {
    return 0;
  }
  if (uVar1 - 0xbe < 0xffffffc1) {
    uVar2 = 0x8000000000000000;
    if (-1 < (int)param_1) {
      uVar2 = 0x7fffffffffffffff;
    }
    return uVar2;
  }
  uVar5 = param_1 & 0x7fffff | 0x800000;
  cVar4 = (char)(param_1 >> 0x17);
  if (uVar1 < 0x96) {
    uVar2 = (ulonglong)(uVar5 >> (0x16U - cVar4 & 0x1f));
  }
  else {
    uVar2 = (ulonglong)uVar5 << (cVar4 + 0x2aU & 0x3f);
  }
  uVar3 = -uVar2;
  if (-1 < (int)param_1) {
    uVar3 = uVar2;
  }
  return uVar3;
}

