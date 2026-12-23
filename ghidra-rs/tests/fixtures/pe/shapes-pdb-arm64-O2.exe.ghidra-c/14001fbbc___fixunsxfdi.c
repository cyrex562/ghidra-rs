
ulong64 __fixunsxfdi(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  uint in_w1;
  ulong64 uVar3;
  
  uVar3 = 0;
  if (((in_w1 >> 0xf & 1) == 0) && (uVar1 = in_w1 & 0x7fff, 0x3ffe < uVar1)) {
    if (uVar1 - 0x3fff < 0x40) {
      pcVar2 = (compiler_rt_f80__struct_2_Abi *)0x0;
      if ((0x3e - uVar1 & 0x40) == 0) {
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)
                 ((ulonglong)param_1 >> ((ulonglong)(0x3e - uVar1 & 0x7f) & 0x3f));
      }
      if (uVar1 - 0x3fff != 0x3f) {
        param_1 = pcVar2;
      }
      return (ulong64)param_1;
    }
    uVar3 = 0xffffffffffffffff;
  }
  return uVar3;
}

