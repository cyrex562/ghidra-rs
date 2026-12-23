
int __ashlsi3(int param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar1 = (param_1 & 0xffffU) >> (ulonglong)(-param_2 & 0xf) |
            ((uint)param_1 >> 0x10) << (ulonglong)(param_2 & 0x1f);
    uVar2 = param_1 << (ulonglong)(param_2 & 0x1f) & 0xffff;
  }
  else {
    uVar2 = 0;
    uVar1 = param_1 << (ulonglong)(param_2 & 0xf);
  }
  return uVar2 | uVar1 << 0x10;
}

