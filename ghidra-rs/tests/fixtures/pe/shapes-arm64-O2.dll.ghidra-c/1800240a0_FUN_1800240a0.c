
ulonglong FUN_1800240a0(ulonglong param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = (uint)param_1;
  if ((int)param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    iVar2 = ((int)uVar1 >> 0x10) >> (param_2 & 0x1f);
    uVar1 = (uVar1 >> 0x10) << (ulonglong)(-param_2 & 0xf) |
            (uVar1 & 0xffff) >> (ulonglong)(param_2 & 0x1f);
  }
  else {
    iVar2 = (int)uVar1 >> 0x1f;
    uVar1 = ((int)uVar1 >> 0x10) >> (param_2 & 0xf);
  }
  return (ulonglong)(uVar1 & 0xffff | iVar2 << 0x10);
}

