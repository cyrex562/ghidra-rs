
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void __powitf2(compiler_rt_f128__struct_0_Abi__struct_1 a,i32 b)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  undefined4 in_stack_00000004;
  uint in_stack_00000008;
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
  undefined4 uStack_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  uVar4 = a.hi._4_4_;
  uVar3 = (undefined4)a.hi;
  uVar2 = a.lo._4_4_;
  puVar1 = (undefined4 *)a.lo;
                    /* Unresolved local var: f128 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: f128 r@[???] */
  if ((in_stack_00000008 & 1) == 0) {
    local_5c = 0x3fff0000;
    local_60 = 0;
    local_64 = 0;
    local_68 = 0;
  }
  else {
    b_00.hi._0_4_ = uVar3;
    b_00.lo = 0x3fff000000000000;
    b_00.hi._4_4_ = uVar4;
    __multf3((compiler_rt_f128__struct_0_Abi__struct_1)ZEXT416(&local_58),b_00);
    local_5c = local_4c;
    local_60 = local_58;
    local_68 = local_50;
    local_64 = local_54;
    uVar2 = local_50;
  }
  if (2 < in_stack_00000008 + 1) {
    uVar5 = in_stack_00000008;
    do {
      a_00.lo._0_4_ = &local_48;
      b_01.lo._4_4_ = in_stack_00000004;
      b_01.lo._0_4_ = b;
      b_01.hi._0_4_ = uVar3;
      b_01.hi._4_4_ = uVar4;
      a_00.lo._4_4_ = uVar2;
      a_00.hi._4_4_ = uVar4;
      a_00.hi._0_4_ = uVar3;
      __multf3(a_00,b_01);
      in_stack_00000004 = uStack_3c;
      b = local_40;
      uVar4 = local_44;
      uVar3 = local_48;
      uVar5 = (int)uVar5 / 2;
      uVar2 = a_00.lo._4_4_;
      if ((uVar5 & 1) != 0) {
        a_01.lo._0_4_ = &local_58;
        b_02.lo._4_4_ = local_5c;
        b_02.lo._0_4_ = local_68;
        b_02.hi._0_4_ = local_48;
        b_02.hi._4_4_ = local_44;
        a_01.lo._4_4_ = a_00.lo._4_4_;
        a_01.hi._4_4_ = local_64;
        a_01.hi._0_4_ = local_60;
        __multf3(a_01,b_02);
        local_68 = local_50;
        local_5c = local_4c;
        local_60 = local_58;
        local_64 = local_54;
        uVar2 = local_50;
      }
    } while (2 < uVar5 + 1);
  }
  if ((int)in_stack_00000008 < 0) {
    b_03.hi._0_4_ = local_60;
    b_03.lo = 0x3fff000000000000;
    b_03.hi._4_4_ = local_64;
    __divtf3((compiler_rt_f128__struct_0_Abi__struct_1)ZEXT416(&local_38),b_03);
    local_5c = local_2c;
    local_60 = local_38;
    local_64 = local_34;
    local_68 = local_30;
  }
  *puVar1 = local_60;
  puVar1[1] = local_64;
  puVar1[2] = local_68;
  puVar1[3] = local_5c;
  return;
}

