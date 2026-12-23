
uint FUN_00405340(uint param_1)

{
  uint extraout_r0;
  uint extraout_r0_00;
  uint uVar1;
  uint uVar2;
  
  FUN_00429ba0(param_1);
  uVar1 = (extraout_r0 & 0x7fffffff) >> 0x17;
  if (uVar1 < 0x96) {
    uVar2 = uVar1 - 0x76;
    if (uVar1 < 0x7f) {
      uVar2 = 1;
    }
    if ((0xffffffffU >> (uVar2 & 0xff) & extraout_r0) != 0) {
      FUN_00428ff8(extraout_r0);
      param_1 = extraout_r0_00;
    }
  }
  return param_1;
}

