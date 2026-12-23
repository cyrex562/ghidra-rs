
ulonglong FUN_18001fa18(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = 0;
  if (((param_2 >> 0xf & 1) == 0) && (0x3ffe < (param_2 & 0x7fff))) {
    if ((param_2 & 0x7fff) < 0x401f) {
      uVar1 = 0x3e - (int)(short)param_2;
      uVar2 = 0;
      if ((uVar1 & 0x40) == 0) {
        uVar2 = param_1 >> ((ulonglong)(uVar1 & 0x7f) & 0x3f);
      }
      return uVar2 & 0xffffffff;
    }
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

