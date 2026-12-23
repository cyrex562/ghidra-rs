
ulonglong FUN_140024064(ulonglong param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = (uint)param_1;
  if ((int)param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar2 = (uVar1 & 0xffff) >> (ulonglong)(-param_2 & 0xf) |
            (uVar1 >> 0x10) << (ulonglong)(param_2 & 0x1f);
    uVar3 = uVar1 << (ulonglong)(param_2 & 0x1f) & 0xffff;
  }
  else {
    uVar3 = 0;
    uVar2 = uVar1 << (ulonglong)(param_2 & 0xf);
  }
  return (ulonglong)(uVar3 | uVar2 << 0x10);
}

