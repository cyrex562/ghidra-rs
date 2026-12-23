
int __unordxf2(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  ulonglong uVar1;
  ulonglong in_x2;
  uint in_w3;
  uint uVar2;
  
  uVar1 = ~(ulonglong)((uint)param_2 & 0x7fff);
  uVar2 = (uint)(uVar1 < 0xffffffffffff8001 &&
                !CARRY8(uVar1 + 0x7fff,
                        (ulonglong)(param_1 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001)))
  ;
  if (~(ulonglong)(in_w3 & 0x7fff) < 0xffffffffffff8001 &&
      !CARRY8(~(ulonglong)(in_w3 & 0x7fff) + 0x7fff,(ulonglong)(in_x2 < 0x8000000000000001))) {
    uVar2 = 1;
  }
  return uVar2;
}

