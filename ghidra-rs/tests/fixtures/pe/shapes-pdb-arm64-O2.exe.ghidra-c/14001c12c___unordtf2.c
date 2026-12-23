
int __unordtf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
              compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  longlong in_x2;
  ulonglong in_x3;
  uint uVar1;
  
  uVar1 = (uint)(~((ulonglong)param_2 & 0x7fffffffffffffff) < 0x8001000000000000 &&
                !CARRY8(~((ulonglong)param_2 & 0x7fffffffffffffff) + 0x7fff000000000000,
                        (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0)));
  if (~(in_x3 & 0x7fffffffffffffff) < 0x8001000000000000 &&
      !CARRY8(~(in_x3 & 0x7fffffffffffffff) + 0x7fff000000000000,(ulonglong)(in_x2 == 0))) {
    uVar1 = 1;
  }
  return uVar1;
}

