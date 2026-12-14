
void exp2q(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  undefined4 *puVar1;
  undefined1 x_00 [16];
  undefined4 local_30;
  undefined4 local_2c;
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  local_2c = x.hi._4_4_;
  local_30 = (undefined4)x.hi;
  puVar1 = (undefined4 *)x.lo;
  x_00._0_4_ = &local_20;
  x_00._4_4_ = &local_30;
  x_00._8_8_ = x.hi;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  exp2((f128)x_00);
  puVar1[2] = local_18;
  puVar1[3] = local_14;
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  return;
}

