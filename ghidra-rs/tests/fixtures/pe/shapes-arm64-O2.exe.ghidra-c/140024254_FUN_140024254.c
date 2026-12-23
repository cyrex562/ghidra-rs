
ulonglong FUN_140024254(ulonglong param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (uint)(param_1 >> 0x10);
  if ((int)param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar1 = uVar1 & 0xffff;
    uVar2 = (uVar1 >> (ulonglong)(param_2 & 0x1f)) << 0x10;
    uVar1 = uVar1 << (ulonglong)(-param_2 & 0xf) |
            ((uint)param_1 & 0xffff) >> (ulonglong)(param_2 & 0x1f);
  }
  else {
    uVar1 = (uVar1 & 0xffff) >> (ulonglong)(param_2 & 0xf);
    uVar2 = 0;
  }
  return (ulonglong)(uVar2 | uVar1 & 0xffff);
}

