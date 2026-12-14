
void __powixf2(compiler_rt_f80__struct_2_Abi a,i32 b)

{
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 *puVar3;
  undefined4 uVar4;
  undefined4 *puVar5;
  uint uVar6;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  uint in_stack_00000018;
  undefined4 local_70;
  undefined4 local_6c;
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
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 auStack_38 [2];
  undefined2 local_30;
  
  puVar3 = (undefined4 *)a.mantissa;
                    /* Unresolved local var: f80 x_a@[DW_OP_breg29(sp): +48]
                       Unresolved local var: f80 r@[DW_OP_breg29(sp): +64]
                       Unresolved local var: i32 x_b@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_70 = CONCAT22(local_70._2_2_,(undefined2)b);
  uVar4 = 0x80000000;
  local_68 = 0;
  local_60 = 0x3fff;
  local_64 = 0x80000000;
  local_5c = 0;
  uVar1 = a._12_4_;
  uVar2 = a._8_4_;
  uVar6 = in_stack_00000018;
  while( true ) {
    if ((uVar6 & 1) != 0) {
      a_00._12_4_ = local_64;
      a_00._8_4_ = local_68;
      b_00.mantissa._4_4_ = local_5c;
      b_00.mantissa._0_4_ = local_60;
      b_00._8_4_ = uVar2;
      b_00._12_4_ = uVar1;
      a_00.mantissa._4_4_ = local_6c;
      a_00.mantissa._0_4_ = &local_58;
      uVar4 = local_6c;
      __mulxf3(a_00,b_00);
      local_5c = local_4c;
      local_60 = local_50;
      local_64 = local_54;
      local_68 = local_58;
    }
    if (uVar6 + 1 < 3) break;
    b_01.mantissa._4_4_ = local_6c;
    b_01.mantissa._0_4_ = local_70;
    b_01._8_4_ = uVar2;
    b_01._12_4_ = uVar1;
    a_01.mantissa._4_4_ = uVar4;
    a_01.mantissa._0_4_ = &local_48;
    a_01._12_4_ = uVar1;
    a_01._8_4_ = uVar2;
    __mulxf3(a_01,b_01);
    uVar6 = (int)uVar6 / 2;
    uVar1 = local_44;
    uVar2 = local_48;
    local_70 = local_40;
    local_6c = local_3c;
  }
  if ((int)in_stack_00000018 < 0) {
    puVar5 = auStack_38;
    b_02._8_4_ = local_68;
    b_02.mantissa = 0x3fff;
    b_02._12_4_ = local_64;
    a_02.mantissa._4_4_ = local_5c;
    a_02.mantissa._0_4_ = puVar5;
    a_02._8_8_ = 0x8000000000000000;
    __divxf3(a_02,b_02);
    local_60._0_2_ = local_30;
  }
  else {
    puVar5 = &local_68;
  }
  uVar4 = *puVar5;
  puVar3[1] = puVar5[1];
  *puVar3 = uVar4;
  *(undefined2 *)(puVar3 + 2) = (undefined2)local_60;
  return;
}

