
int __lshrsi3(int param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar2 = (((uint)param_1 >> 0x10) >> (ulonglong)(param_2 & 0x1f)) << 0x10;
    uVar1 = ((uint)param_1 >> 0x10) << (ulonglong)(-param_2 & 0xf) |
            (param_1 & 0xffffU) >> (ulonglong)(param_2 & 0x1f);
  }
  else {
    uVar1 = ((uint)param_1 >> 0x10) >> (ulonglong)(param_2 & 0xf);
    uVar2 = 0;
  }
  return uVar2 | uVar1 & 0xffff;
}

