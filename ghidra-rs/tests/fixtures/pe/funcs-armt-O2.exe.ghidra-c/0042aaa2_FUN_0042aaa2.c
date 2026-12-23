
uint FUN_0042aaa2(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  
  if ((int)param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar1 = param_1 << (param_2 & 0xff) & 0xffff;
    uVar2 = (param_1 & 0xffff) >> (-param_2 & 0xf) | (param_1 >> 0x10) << (param_2 & 0xff);
  }
  else {
    uVar2 = param_1 << (param_2 & 0xf);
    uVar1 = 0;
  }
  return uVar1 | uVar2 << 0x10;
}

