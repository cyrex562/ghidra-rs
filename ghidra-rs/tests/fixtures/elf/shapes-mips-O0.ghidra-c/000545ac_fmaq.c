
void fmaq(compiler_rt_f128__struct_0_Abi__struct_1 x,compiler_rt_f128__struct_0_Abi__struct_1 y,
         compiler_rt_f128__struct_0_Abi__struct_1 z)

{
  undefined1 y_00 [16];
  undefined1 z_00 [16];
  undefined4 *puVar1;
  undefined1 x_00 [16];
  undefined4 in_stack_00000030;
  undefined4 in_stack_00000034;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  local_4c = x.hi._4_4_;
  local_50 = (undefined4)x.hi;
  puVar1 = (undefined4 *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  x_00._8_4_ = (int)register0x00000074 + -0x40;
  x_00._12_4_ = (int)register0x00000074 + -0x30;
  local_48 = (undefined4)y.lo;
  local_44 = y.lo._4_4_;
  x_00._0_4_ = &local_20;
  y_00._8_4_ = (undefined4)z.lo;
  y_00._0_8_ = y.hi;
  y_00._12_4_ = z.lo._4_4_;
  z_00._8_4_ = in_stack_00000030;
  z_00._0_8_ = z.hi;
  z_00._12_4_ = in_stack_00000034;
  x_00._4_4_ = &local_50;
  fma_f128((f128)x_00,(f128)y_00,(f128)z_00);
  puVar1[2] = local_18;
  puVar1[3] = local_14;
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  return;
}

