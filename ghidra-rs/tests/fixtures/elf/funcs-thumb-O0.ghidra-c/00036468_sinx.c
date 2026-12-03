
void sinx(f80 x,i32 iy)

{
  compiler_rt_f80__struct_2_Abi b;
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  compiler_rt_f80__struct_2_Abi b_03;
  compiler_rt_f80__struct_2_Abi b_04;
  compiler_rt_f80__struct_2_Abi b_05;
  compiler_rt_f80__struct_2_Abi b_06;
  compiler_rt_f80__struct_2_Abi b_07;
  compiler_rt_f80__struct_2_Abi b_08;
  compiler_rt_f80__struct_2_Abi b_09;
  compiler_rt_f80__struct_2_Abi b_10;
  compiler_rt_f80__struct_2_Abi b_11;
  compiler_rt_f80__struct_2_Abi b_12;
  undefined4 uVar1;
  undefined4 uVar2;
  ushort uVar3;
  undefined8 *in_r1;
  undefined4 extraout_r1;
  undefined4 in_r2;
  undefined4 in_r3;
  undefined8 *puVar4;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi a;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  compiler_rt_f80__struct_2_Abi a_03;
  compiler_rt_f80__struct_2_Abi a_04;
  compiler_rt_f80__struct_2_Abi a_05;
  compiler_rt_f80__struct_2_Abi a_06;
  compiler_rt_f80__struct_2_Abi a_07;
  compiler_rt_f80__struct_2_Abi a_08;
  compiler_rt_f80__struct_2_Abi a_09;
  compiler_rt_f80__struct_2_Abi a_10;
  compiler_rt_f80__struct_2_Abi a_11;
  compiler_rt_f80__struct_2_Abi a_12;
  ushort in_stack_00000000;
  int in_stack_00000008;
  undefined4 local_138;
  undefined4 local_134;
  undefined4 local_130;
  undefined4 local_12c;
  undefined4 local_128;
  undefined4 local_124;
  undefined4 local_120;
  undefined4 local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined2 local_110;
  undefined4 local_108;
  undefined4 local_104;
  undefined2 local_100;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined2 local_f0;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined2 local_e0;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined2 local_d0;
  undefined4 local_c8;
  undefined4 local_c4;
  undefined2 local_c0;
  undefined4 local_b8;
  undefined4 local_b4;
  undefined2 local_b0;
  undefined4 local_a8;
  undefined4 local_a4;
  ushort local_a0;
  undefined4 local_98;
  undefined4 local_94;
  undefined2 local_90;
  undefined4 local_88;
  undefined4 local_84;
  ushort local_80;
  undefined4 local_78;
  undefined4 local_74;
  undefined2 local_70;
  undefined4 local_68;
  undefined4 local_64;
  ushort local_60;
  undefined4 local_58;
  undefined4 local_54;
  ushort local_50;
  undefined4 local_48;
  undefined4 local_44;
  ushort local_40;
  undefined4 local_38;
  undefined4 local_34;
  ushort local_30;
  
                    /* Unresolved local var: f64 S2@[???]
                       Unresolved local var: f64 S3@[???]
                       Unresolved local var: f64 S4@[???]
                       Unresolved local var: f64 S5@[???]
                       Unresolved local var: f64 S6@[???]
                       Unresolved local var: f64 S7@[???]
                       Unresolved local var: f64 S8@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: f80 v@[???]
                       Unresolved local var: f80 r@[???] */
  puVar4 = in_r1 + 1;
  a.mantissa._4_4_ = *(undefined4 *)puVar4;
  a.mantissa._0_4_ = &local_138;
  b._8_4_ = *(undefined4 *)in_r1;
  b.mantissa = *puVar4;
  b._12_4_ = *(undefined4 *)((int)in_r1 + 4);
  a._8_8_ = *in_r1;
  __mulxf3(a,b);
  a_06._12_4_ = local_134;
  a_06._8_4_ = local_138;
  a_05._12_4_ = local_134;
  a_05._8_4_ = local_138;
  a_04._12_4_ = local_134;
  a_04._8_4_ = local_138;
  a_03._12_4_ = local_134;
  a_03._8_4_ = local_138;
  a_02._12_4_ = local_134;
  a_02._8_4_ = local_138;
  a_01._12_4_ = local_134;
  a_01._8_4_ = local_138;
  a_00._12_4_ = local_134;
  a_00._8_4_ = local_138;
  a_00.mantissa._4_4_ = *(undefined4 *)((int)in_r1 + 4);
  a_00.mantissa._0_4_ = &local_128;
  b_00.mantissa._4_4_ = local_12c;
  b_00.mantissa._0_4_ = local_130;
  b_00._8_4_ = *(undefined4 *)in_r1;
  b_00._12_4_ = a_00.mantissa._4_4_;
  __mulxf3(a_00,b_00);
  a_01.mantissa._0_4_ = &local_118;
  b_01.mantissa._4_4_ = local_12c;
  b_01.mantissa._0_4_ = local_130;
  b_01._8_4_ = 0x59fb2000;
  b_01._12_4_ = 0xbc9b9750;
  a_01.mantissa._4_4_ = 0xbc9b9750;
  __mulxf3(a_01,b_01);
  local_48 = local_118;
  local_54 = 0xd72175e8;
  local_44 = local_114;
  local_40 = local_110;
  local_58 = 0xd9700000;
  local_50 = 0xbfd6;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_02.mantissa._0_4_ = &local_108;
  b_02.mantissa._4_4_ = local_12c;
  b_02.mantissa._0_4_ = local_130;
  b_02._8_4_ = local_38;
  b_02._12_4_ = local_34;
  a_02.mantissa._4_4_ = local_34;
  __mulxf3(a_02,b_02);
  local_48 = local_108;
  local_54 = 0xb09215c8;
  local_58 = 0x121da800;
  local_44 = local_104;
  local_40 = local_100;
  local_50 = 0x3fde;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_03.mantissa._0_4_ = &local_f8;
  b_03.mantissa._4_4_ = local_12c;
  b_03.mantissa._0_4_ = local_130;
  b_03._8_4_ = local_38;
  b_03._12_4_ = local_34;
  a_03.mantissa._4_4_ = local_34;
  __mulxf3(a_03,b_03);
  local_48 = local_f8;
  local_54 = 0xd7322b27;
  local_58 = 0x8b656800;
  local_44 = local_f4;
  local_40 = local_f0;
  local_50 = 0xbfe5;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_04.mantissa._0_4_ = &local_e8;
  b_04.mantissa._4_4_ = local_12c;
  b_04.mantissa._0_4_ = local_130;
  b_04._8_4_ = local_38;
  b_04._12_4_ = local_34;
  a_04.mantissa._4_4_ = local_34;
  __mulxf3(a_04,b_04);
  local_48 = local_e8;
  local_54 = 0xb8ef1d2a;
  local_58 = 0xab07b800;
  local_44 = local_e4;
  local_40 = local_e0;
  local_50 = 0x3fec;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_05.mantissa._0_4_ = &local_d8;
  b_05.mantissa._4_4_ = local_12c;
  b_05.mantissa._0_4_ = local_130;
  b_05._8_4_ = local_38;
  b_05._12_4_ = local_34;
  a_05.mantissa._4_4_ = local_34;
  __mulxf3(a_05,b_05);
  local_48 = local_d8;
  local_54 = 0xd00d00d0;
  local_58 = 0xcfc0800;
  local_44 = local_d4;
  local_40 = local_d0;
  local_50 = 0xbff2;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_06.mantissa._0_4_ = &local_c8;
  b_06.mantissa._4_4_ = local_12c;
  b_06.mantissa._0_4_ = local_130;
  b_06._8_4_ = local_38;
  b_06._12_4_ = local_34;
  a_06.mantissa._4_4_ = local_34;
  __mulxf3(a_06,b_06);
  local_48 = local_c8;
  local_54 = 0x88888888;
  local_58 = 0x88888800;
  local_44 = local_c4;
  local_40 = local_c0;
  local_50 = 0x3ff8;
  add_f80(x,in_q1);
  uVar2 = local_34;
  uVar1 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if (in_stack_00000008 == 0) {
    a_11._12_4_ = local_134;
    a_11._8_4_ = local_138;
    a_11.mantissa._0_4_ = &local_b8;
    b_11.mantissa._4_4_ = local_12c;
    b_11.mantissa._0_4_ = local_130;
    b_11._8_4_ = local_38;
    b_11._12_4_ = local_34;
    a_11.mantissa._4_4_ = extraout_r1;
    __mulxf3(a_11,b_11);
    local_48 = local_b8;
    local_54 = 0xaaaaaaaa;
    local_58 = 0xaaaaaaab;
    local_44 = local_b4;
    local_40 = local_b0;
    local_50 = 0xbffc;
    add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    a_12.mantissa._0_4_ = &local_a8;
    b_12.mantissa._4_4_ = local_11c;
    b_12.mantissa._0_4_ = local_120;
    b_12._8_4_ = local_38;
    b_12._12_4_ = local_34;
    a_12.mantissa._4_4_ = local_34;
    a_12._12_4_ = local_124;
    a_12._8_4_ = local_128;
    __mulxf3(a_12,b_12);
    local_58 = *(undefined4 *)in_r1;
    local_54 = *(undefined4 *)((int)in_r1 + 4);
    local_50 = *(ushort *)puVar4;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg2(r2):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_44 = local_a4;
    local_48 = local_a8;
    local_40 = local_a0;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg0(r0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  }
  else {
    a_07.mantissa._0_4_ = &local_98;
    b_07._8_4_ = in_r2;
    b_07.mantissa = 0x3ffe;
    b_07._12_4_ = in_r3;
    a_07.mantissa._4_4_ = in_r2;
    a_07._8_8_ = 0x8000000000000000;
    __mulxf3(a_07,b_07);
    a_08.mantissa._0_4_ = &local_88;
    b_08.mantissa._4_4_ = local_11c;
    b_08.mantissa._0_4_ = local_120;
    b_08._8_4_ = uVar1;
    b_08._12_4_ = uVar2;
    a_08.mantissa._4_4_ = a_07.mantissa._4_4_;
    a_08._12_4_ = local_124;
    a_08._8_4_ = local_128;
    __mulxf3(a_08,b_08);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_88;
    local_40 = local_80 ^ 0x8000;
    local_44 = local_84;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg4(r4):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_54 = local_94;
    local_58 = local_98;
    local_50 = local_90;
    add_f80(x,in_q1);
    a_09.mantissa._0_4_ = &local_78;
    a_09._12_4_ = local_134;
    a_09._8_4_ = local_138;
    b_09.mantissa._4_4_ = local_12c;
    b_09.mantissa._0_4_ = local_130;
    b_09._8_4_ = local_38;
    b_09._12_4_ = local_34;
    a_09.mantissa._4_4_ = local_34;
    __mulxf3(a_09,b_09);
    local_58 = local_78;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = in_stack_00000000 ^ 0x8000;
    local_54 = local_74;
    local_50 = local_70;
    add_f80(x,in_q1);
    uVar3 = local_30;
    uVar2 = local_34;
    uVar1 = local_38;
    a_10.mantissa._0_4_ = &local_68;
    b_10.mantissa._4_4_ = local_11c;
    b_10.mantissa._0_4_ = local_120;
    b_10._8_4_ = 0xaaaaaaab;
    b_10._12_4_ = 0xaaaaaaaa;
    a_10.mantissa._4_4_ = 0xaaaaaaaa;
    a_10._12_4_ = local_124;
    a_10._8_4_ = local_128;
    __mulxf3(a_10,b_10);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_68;
    local_40 = local_60 ^ 0x8000;
    local_44 = local_64;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg4(r4):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_54 = uVar2;
    local_58 = uVar1;
    local_50 = uVar3;
    add_f80(x,in_q1);
    local_58 = *(undefined4 *)in_r1;
    local_54 = *(undefined4 *)((int)in_r1 + 4);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_38;
    local_40 = local_30 ^ 0x8000;
    local_50 = *(ushort *)puVar4;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg4(r4):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_44 = local_34;
  }
  add_f80(x,in_q1);
  *(ushort *)(iy + 8) = local_30;
  *(undefined4 *)iy = local_38;
  *(undefined4 *)(iy + 4) = local_34;
  return;
}

