
void __addtf3(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  undefined1 b_00 [16];
  undefined4 *puVar1;
  undefined1 a_00 [16];
  undefined4 in_stack_00000020;
  undefined4 in_stack_00000024;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  
  a_00._12_4_ = a.hi._4_4_;
  local_40 = (undefined4)a.hi;
  puVar1 = (undefined4 *)a.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_34 = b.lo._4_4_;
  local_38 = (undefined4)b.lo;
  a_00._0_4_ = &local_20;
  a_00._8_4_ = (int)register0x00000074 + -0x30;
  b_00._8_4_ = in_stack_00000020;
  b_00._0_8_ = b.hi;
  b_00._12_4_ = in_stack_00000024;
  a_00._4_4_ = &local_40;
  local_3c = a_00._12_4_;
  add_f128((f128)a_00,(f128)b_00);
  puVar1[2] = local_18;
  puVar1[3] = local_14;
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  return;
}

