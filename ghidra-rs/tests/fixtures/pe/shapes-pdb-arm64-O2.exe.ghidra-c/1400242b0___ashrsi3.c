
int __ashrsi3(int param_1,int param_2)

{
  uint uVar1;
  int iVar2;
  
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    iVar2 = (param_1 >> 0x10) >> (param_2 & 0x1fU);
    uVar1 = ((uint)param_1 >> 0x10) << (ulonglong)(-param_2 & 0xf) |
            (param_1 & 0xffffU) >> (ulonglong)(param_2 & 0x1f);
  }
  else {
    iVar2 = param_1 >> 0x1f;
    uVar1 = (param_1 >> 0x10) >> (param_2 & 0xfU);
  }
  return uVar1 & 0xffff | iVar2 << 0x10;
}

