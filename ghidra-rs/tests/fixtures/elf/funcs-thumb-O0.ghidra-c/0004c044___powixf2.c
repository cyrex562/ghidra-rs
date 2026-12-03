
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void __powixf2(compiler_rt_f80__struct_2_Abi a,i32 b)

{
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  compiler_rt_f80__struct_2_Abi b_03;
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  uint uVar5;
  undefined4 uVar6;
  uint uVar7;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  compiler_rt_f80__struct_2_Abi a_03;
  uint in_stack_00000008;
  undefined4 *local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 *puStack_4c;
  undefined4 local_48;
  undefined4 local_44;
  uint local_40;
  undefined4 uStack_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined2 local_30;
  
  uVar4 = a._12_4_;
  uVar3 = a._8_4_;
  puVar1 = (undefined4 *)a.mantissa;
  puVar2 = &local_58;
  uVar6 = 0;
  uVar5 = b & 0xffff;
                    /* Unresolved local var: f80 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: f80 r@[???] */
  if ((in_stack_00000008 & 1) == 0) {
    local_64 = 0x3fff;
    local_60 = 0x80000000;
    local_5c = 0;
    local_68 = (undefined4 *)0x0;
  }
  else {
    a_00.mantissa._0_4_ = &local_58;
    b_00._8_4_ = uVar3;
    b_00.mantissa = 0x3fff;
    b_00._12_4_ = uVar4;
    a_00.mantissa._4_4_ = 0x3fff;
    a_00._8_8_ = 0x8000000000000000;
    __mulxf3(a_00,b_00);
    local_64 = local_50;
    local_5c = local_58;
    local_68 = puStack_4c;
    local_60 = local_54;
    puVar2 = puStack_4c;
  }
  if (2 < in_stack_00000008 + 1) {
    uVar7 = in_stack_00000008;
    do {
      a_01.mantissa._0_4_ = &local_48;
      b_01.mantissa._4_4_ = uVar6;
      b_01.mantissa._0_4_ = uVar5;
      b_01._8_4_ = uVar3;
      b_01._12_4_ = uVar4;
      a_01.mantissa._4_4_ = puVar2;
      a_01._12_4_ = uVar4;
      a_01._8_4_ = uVar3;
      __mulxf3(a_01,b_01);
      uVar6 = uStack_3c;
      uVar5 = local_40;
      uVar4 = local_44;
      uVar3 = local_48;
      uVar7 = (int)uVar7 / 2;
      puVar2 = a_01.mantissa._4_4_;
      if ((uVar7 & 1) != 0) {
        a_02.mantissa._0_4_ = &local_58;
        b_02.mantissa._4_4_ = local_68;
        b_02.mantissa._0_4_ = local_64;
        b_02._8_4_ = local_48;
        b_02._12_4_ = local_44;
        a_02.mantissa._4_4_ = a_01.mantissa._4_4_;
        a_02._12_4_ = local_60;
        a_02._8_4_ = local_5c;
        __mulxf3(a_02,b_02);
        local_64 = local_50;
        local_68 = puStack_4c;
        local_5c = local_58;
        local_60 = local_54;
        puVar2 = puStack_4c;
      }
    } while (2 < uVar7 + 1);
  }
  if ((int)in_stack_00000008 < 0) {
    a_03.mantissa._0_4_ = &local_38;
    b_03._8_4_ = local_5c;
    b_03.mantissa = 0x3fff;
    b_03._12_4_ = local_60;
    a_03.mantissa._4_4_ = 0x3fff;
    a_03._8_8_ = 0x8000000000000000;
    __divxf3(a_03,b_03);
    local_5c = local_38;
    local_60 = local_34;
  }
  else {
    local_30 = (undefined2)local_64;
  }
  *puVar1 = local_5c;
  puVar1[1] = local_60;
  *(undefined2 *)(puVar1 + 2) = local_30;
  return;
}

