
void fabsq(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  undefined4 *puVar1;
  undefined4 in_stack_00000000;
  uint in_stack_00000004;
  
  puVar1 = (undefined4 *)a.lo;
                    /* Unresolved local var: u128 remove_sign@[???] */
  *puVar1 = (int)a.hi;
  puVar1[1] = a.hi._4_4_;
  puVar1[2] = in_stack_00000000;
  puVar1[3] = in_stack_00000004 & 0x7fffffff;
  return;
}

