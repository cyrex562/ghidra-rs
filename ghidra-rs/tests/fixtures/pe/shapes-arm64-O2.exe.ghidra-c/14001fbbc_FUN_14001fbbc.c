
ulonglong FUN_14001fbbc(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = 0;
  if (((param_2 >> 0xf & 1) == 0) && (uVar1 = param_2 & 0x7fff, 0x3ffe < uVar1)) {
    if (uVar1 - 0x3fff < 0x40) {
      uVar2 = 0;
      if ((0x3e - uVar1 & 0x40) == 0) {
        uVar2 = param_1 >> ((ulonglong)(0x3e - uVar1 & 0x7f) & 0x3f);
      }
      if (uVar1 - 0x3fff != 0x3f) {
        param_1 = uVar2;
      }
      return param_1;
    }
    uVar2 = 0xffffffffffffffff;
  }
  return uVar2;
}

