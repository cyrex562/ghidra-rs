
uint __fixunsxfsi(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  uint in_w1;
  uint uVar2;
  
  uVar2 = 0;
  if (((in_w1 >> 0xf & 1) == 0) && (0x3ffe < (in_w1 & 0x7fff))) {
    if ((in_w1 & 0x7fff) < 0x401f) {
      uVar1 = 0x3e - (int)(short)in_w1;
      uVar2 = 0;
      if ((uVar1 & 0x40) == 0) {
        uVar2 = (uint)((ulonglong)param_1 >> ((ulonglong)(uVar1 & 0x7f) & 0x3f));
      }
      return uVar2;
    }
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

