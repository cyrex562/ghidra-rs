
void __powitf2(compiler_rt_f128__struct_0_Abi__struct_1 a,i32 b)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  undefined4 uVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 *puVar5;
  uint uVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  undefined4 in_stack_00000014;
  uint in_stack_00000018;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  i32 local_40;
  undefined4 local_3c;
  undefined4 auStack_38 [2];
  undefined4 local_30;
  undefined4 local_2c;
  
  puVar2 = (undefined4 *)a.lo;
                    /* Unresolved local var: f128 x_a@[DW_OP_breg29(sp): +48]
                       Unresolved local var: f128 r@[DW_OP_breg29(sp): +64]
                       Unresolved local var: i32 x_b@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  uVar4 = 0x3fff0000;
  local_68 = 0;
  local_64 = 0;
  local_60 = 0;
  local_5c = 0x3fff0000;
  uVar3 = a.hi._4_4_;
  uVar1 = (int)a.hi;
  uVar6 = in_stack_00000018;
  while( true ) {
    if ((uVar6 & 1) != 0) {
      a_00.hi._4_4_ = local_64;
      a_00.hi._0_4_ = local_68;
      b_00.lo._4_4_ = local_5c;
      b_00.lo._0_4_ = local_60;
      b_00.hi._0_4_ = uVar1;
      b_00.hi._4_4_ = uVar3;
      a_00.lo._4_4_ = in_stack_00000014;
      a_00.lo._0_4_ = &local_58;
      uVar4 = in_stack_00000014;
      __multf3(a_00,b_00);
      local_5c = local_4c;
      local_60 = local_50;
      local_64 = local_54;
      local_68 = local_58;
    }
    if (uVar6 + 1 < 3) break;
    b_01.lo._4_4_ = in_stack_00000014;
    b_01.lo._0_4_ = b;
    b_01.hi._0_4_ = uVar1;
    b_01.hi._4_4_ = uVar3;
    a_01.lo._4_4_ = uVar4;
    a_01.lo._0_4_ = &local_48;
    a_01.hi._4_4_ = uVar3;
    a_01.hi._0_4_ = uVar1;
    __multf3(a_01,b_01);
    uVar6 = (int)uVar6 / 2;
    uVar3 = local_44;
    uVar1 = local_48;
    in_stack_00000014 = local_3c;
    b = local_40;
  }
  if ((int)in_stack_00000018 < 0) {
    puVar5 = auStack_38;
    b_02.hi._0_4_ = local_68;
    b_02.lo = 0x3fff000000000000;
    b_02.hi._4_4_ = local_64;
    a_02.lo._4_4_ = local_5c;
    a_02.lo._0_4_ = puVar5;
    a_02.hi = 0;
    __divtf3(a_02,b_02);
    local_5c = local_2c;
    local_60 = local_30;
  }
  else {
    puVar5 = &local_68;
  }
  uVar4 = *puVar5;
  uVar3 = puVar5[1];
  puVar2[3] = local_5c;
  puVar2[2] = local_60;
  puVar2[1] = uVar3;
  *puVar2 = uVar4;
  return;
}

