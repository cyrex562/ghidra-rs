
void cosx(f80 x)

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
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  ushort uVar5;
  ushort uVar6;
  undefined4 *in_r0;
  undefined8 *in_r1;
  undefined4 extraout_r1;
  undefined4 in_r2;
  undefined4 in_r3;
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
  undefined4 local_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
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
  undefined2 local_a0;
  undefined4 local_98;
  undefined4 local_94;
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
  
                    /* Unresolved local var: f64 C2@[???]
                       Unresolved local var: f64 C3@[???]
                       Unresolved local var: f64 C4@[???]
                       Unresolved local var: f64 C5@[???]
                       Unresolved local var: f64 C6@[???]
                       Unresolved local var: f64 C7@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: f80 r@[???]
                       Unresolved local var: f80 hz@[???]
                       Unresolved local var: f80 w@[???] */
  a.mantissa._0_4_ = &local_108;
  b._8_4_ = *(undefined4 *)in_r1;
  b.mantissa = in_r1[1];
  b._12_4_ = *(undefined4 *)((int)in_r1 + 4);
  a.mantissa._4_4_ = in_r1;
  a._8_8_ = *in_r1;
  __mulxf3(a,b);
  a_06._12_4_ = local_104;
  a_06._8_4_ = local_108;
  a_05._12_4_ = local_104;
  a_05._8_4_ = local_108;
  a_04._12_4_ = local_104;
  a_04._8_4_ = local_108;
  a_03._12_4_ = local_104;
  a_03._8_4_ = local_108;
  a_02._12_4_ = local_104;
  a_02._8_4_ = local_108;
  a_01._12_4_ = local_104;
  a_01._8_4_ = local_108;
  a_00._12_4_ = local_104;
  a_00._8_4_ = local_108;
  a_00.mantissa._0_4_ = &local_f8;
  b_00.mantissa._4_4_ = local_fc;
  b_00.mantissa._0_4_ = local_100;
  b_00._8_4_ = 0xae21f000;
  b_00._12_4_ = 0xd564ecd7;
  a_00.mantissa._4_4_ = 0xd564ecd7;
  __mulxf3(a_00,b_00);
  local_48 = local_f8;
  local_54 = 0xc9c9a095;
  local_44 = local_f4;
  local_40 = local_f0;
  local_58 = 0xe8a94800;
  local_50 = 0xbfda;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_01.mantissa._0_4_ = &local_e8;
  b_01.mantissa._4_4_ = local_fc;
  b_01.mantissa._0_4_ = local_100;
  b_01._8_4_ = local_38;
  b_01._12_4_ = local_34;
  a_01.mantissa._4_4_ = local_34;
  __mulxf3(a_01,b_01);
  local_48 = local_e8;
  local_54 = 0x8f76c655;
  local_58 = 0x76678800;
  local_44 = local_e4;
  local_40 = local_e0;
  local_50 = 0x3fe2;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_02.mantissa._0_4_ = &local_d8;
  b_02.mantissa._4_4_ = local_fc;
  b_02.mantissa._0_4_ = local_100;
  b_02._8_4_ = local_38;
  b_02._12_4_ = local_34;
  a_02.mantissa._4_4_ = local_34;
  __mulxf3(a_02,b_02);
  local_48 = local_d8;
  local_54 = 0x93f27dbb;
  local_58 = 0x1791000;
  local_44 = local_d4;
  local_40 = local_d0;
  local_50 = 0xbfe9;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_03.mantissa._0_4_ = &local_c8;
  b_03.mantissa._4_4_ = local_fc;
  b_03.mantissa._0_4_ = local_100;
  b_03._8_4_ = local_38;
  b_03._12_4_ = local_34;
  a_03.mantissa._4_4_ = local_34;
  __mulxf3(a_03,b_03);
  local_48 = local_c8;
  local_54 = 0xd00d00d0;
  local_58 = 0xc711000;
  local_44 = local_c4;
  local_40 = local_c0;
  local_50 = 0x3fef;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_04.mantissa._0_4_ = &local_b8;
  b_04.mantissa._4_4_ = local_fc;
  b_04.mantissa._0_4_ = local_100;
  b_04._8_4_ = local_38;
  b_04._12_4_ = local_34;
  a_04.mantissa._4_4_ = local_34;
  __mulxf3(a_04,b_04);
  local_48 = local_b8;
  local_54 = 0xb60b60b6;
  local_58 = 0xb608000;
  local_44 = local_b4;
  local_40 = local_b0;
  local_50 = 0xbff5;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_05.mantissa._0_4_ = &local_a8;
  b_05.mantissa._4_4_ = local_fc;
  b_05.mantissa._0_4_ = local_100;
  b_05._8_4_ = local_38;
  b_05._12_4_ = local_34;
  a_05.mantissa._4_4_ = local_34;
  __mulxf3(a_05,b_05);
  local_48 = local_a8;
  local_54 = 0xaaaaaaaa;
  local_58 = 0xaaaaaa9b;
  local_44 = local_a4;
  local_40 = local_a0;
  local_50 = 0x3ffa;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_06.mantissa._0_4_ = &local_98;
  b_06.mantissa._4_4_ = local_fc;
  b_06.mantissa._0_4_ = local_100;
  b_06._8_4_ = local_38;
  b_06._12_4_ = local_34;
  a_06.mantissa._4_4_ = local_34;
  __mulxf3(a_06,b_06);
  a_07.mantissa._0_4_ = &local_88;
  b_07._8_4_ = local_108;
  b_07.mantissa = 0x3ffe;
  b_07._12_4_ = local_104;
  a_07.mantissa._4_4_ = a_06.mantissa._4_4_;
  a_07._8_8_ = 0x8000000000000000;
  __mulxf3(a_07,b_07);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_58 = 0;
  local_54 = 0x80000000;
  local_50 = 0x3fff;
  local_44 = local_84;
  local_48 = local_88;
  local_40 = local_80 ^ 0x8000;
  add_f80(x,in_q1);
  uVar5 = local_30;
  uVar3 = local_34;
  uVar1 = local_38;
  local_40 = local_30 ^ 0x8000;
  local_48 = local_38;
  local_44 = local_34;
  local_54 = 0x80000000;
  local_58 = 0;
  local_50 = 0x3fff;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_54 = local_34;
  local_58 = local_38;
  local_50 = local_30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_44 = local_84;
  local_48 = local_88;
  local_40 = local_80 ^ 0x8000;
  add_f80(x,in_q1);
  uVar6 = local_30;
  uVar4 = local_34;
  uVar2 = local_38;
  a_08.mantissa._0_4_ = &local_78;
  b_08.mantissa._4_4_ = local_fc;
  b_08.mantissa._0_4_ = local_100;
  b_08._8_4_ = local_98;
  b_08._12_4_ = local_94;
  a_08.mantissa._4_4_ = extraout_r1;
  a_08._12_4_ = local_104;
  a_08._8_4_ = local_108;
  __mulxf3(a_08,b_08);
  a_09.mantissa._4_4_ = *(undefined4 *)((int)in_r1 + 0xc);
  a_09.mantissa._0_4_ = &local_68;
  b_09._8_4_ = in_r2;
  b_09.mantissa = in_r1[1];
  b_09._12_4_ = in_r3;
  a_09._8_8_ = *in_r1;
  __mulxf3(a_09,b_09);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_48 = local_68;
  local_40 = local_60 ^ 0x8000;
  local_44 = local_64;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg4(r4):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_54 = local_74;
  local_58 = local_78;
  local_50 = local_70;
  add_f80(x,in_q1);
  local_48 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_58 = uVar2;
  local_44 = local_34;
  local_40 = local_30;
  local_50 = uVar6;
  local_54 = uVar4;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_48 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_54 = uVar3;
  local_58 = uVar1;
  local_44 = local_34;
  local_40 = local_30;
  local_50 = uVar5;
  add_f80(x,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  *in_r0 = local_38;
  in_r0[1] = local_34;
  *(ushort *)(in_r0 + 2) = local_30;
  return;
}

