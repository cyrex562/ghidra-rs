
void cosx(f80 x,f80 y)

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
  undefined4 uVar5;
  undefined4 *puVar6;
  undefined4 *puVar7;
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
  undefined4 uVar8;
  undefined2 uVar9;
  undefined4 local_188;
  undefined4 local_184;
  undefined4 local_180;
  undefined4 local_17c;
  undefined4 local_178;
  undefined4 local_174;
  undefined4 local_170;
  undefined4 local_16c;
  undefined4 local_168;
  undefined4 local_164;
  undefined4 local_160;
  undefined4 local_15c;
  undefined4 local_158;
  undefined4 local_154;
  undefined2 local_150;
  undefined4 local_148;
  undefined4 local_144;
  ushort local_140;
  undefined2 uStack_13e;
  undefined4 local_13c;
  undefined4 local_138;
  undefined4 local_134;
  undefined2 local_130;
  undefined4 local_128;
  undefined4 local_124;
  ushort local_120;
  undefined2 uStack_11e;
  undefined4 local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined2 local_110;
  undefined4 local_108;
  undefined4 local_104;
  ushort local_100;
  undefined2 uStack_fe;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined2 local_f0;
  undefined4 local_e8;
  undefined4 local_e4;
  ushort local_e0;
  undefined2 uStack_de;
  undefined4 local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined2 local_d0;
  undefined4 local_c8;
  undefined4 local_c4;
  ushort local_c0;
  undefined2 uStack_be;
  undefined4 local_bc;
  undefined4 local_b8;
  undefined4 local_b4;
  undefined2 local_b0;
  undefined4 local_a8;
  undefined4 local_a4;
  ushort local_a0;
  undefined2 uStack_9e;
  undefined4 local_9c;
  undefined4 local_98;
  undefined4 local_94;
  ushort local_90;
  undefined1 local_88 [4];
  undefined4 local_84;
  undefined4 local_7c;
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
  
                    /* Unresolved local var: f80 z@[DW_OP_breg29(sp): +64]
                       Unresolved local var: f64 C2@[???]
                       Unresolved local var: f64 C3@[???]
                       Unresolved local var: f64 C4@[???]
                       Unresolved local var: f64 C5@[???]
                       Unresolved local var: f64 C6@[???]
                       Unresolved local var: f64 C7@[???]
                       Unresolved local var: f80 hz@[???]
                       Unresolved local var: f80 w@[???] */
  puVar7 = (undefined4 *)
           CONCAT22((short)((uint)register0x00000018 >> 0x10),(short)((unkuint10)x >> 0x40));
  a.mantissa._4_4_ = (undefined8 *)((unkuint10)x >> 0x20);
  puVar6 = SUB104(x,0);
  local_170 = *(undefined4 *)(a.mantissa._4_4_ + 1);
  a.mantissa._0_4_ = &local_188;
  local_178 = *(undefined4 *)a.mantissa._4_4_;
  local_16c = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  local_174 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  local_168 = *(undefined4 *)a.mantissa._4_4_;
  local_164 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  local_160 = *(undefined4 *)(a.mantissa._4_4_ + 1);
  local_15c = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  b.exponent = (short)*(undefined4 *)a.mantissa._4_4_;
  b.mantissa = a.mantissa._4_4_[1];
  b._10_2_ = (short)((uint)*(undefined4 *)a.mantissa._4_4_ >> 0x10);
  b._12_4_ = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  a._8_8_ = *a.mantissa._4_4_;
  __mulxf3(a,b);
  a_00.mantissa._0_4_ = &local_158;
  uVar9 = 0xf000;
  a_00._12_4_ = local_184;
  a_00._8_4_ = local_188;
  b_00.mantissa._4_4_ = local_17c;
  b_00.mantissa._0_4_ = local_180;
  b_00.exponent = 0xf000;
  b_00._10_2_ = 0xae21;
  b_00._12_4_ = 0xd564ecd7;
  a_00.mantissa._4_4_ = 0x3fd2;
  uVar8 = local_180;
  uVar4 = local_17c;
  __mulxf3(a_00,b_00);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_154;
  local_48 = local_158;
  local_40 = local_150;
  local_54 = 0xc9c9a095;
  local_58 = 0xe8a94800;
  local_50 = 0xbfda;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_01.mantissa._0_4_ = &local_138;
  local_148 = local_38;
  local_144 = local_34;
  _local_140 = CONCAT22(uStack_13e,local_30);
  uVar9 = (undefined2)local_38;
  a_01._12_4_ = local_184;
  a_01._8_4_ = local_188;
  b_01.mantissa._4_4_ = local_17c;
  b_01.mantissa._0_4_ = local_180;
  b_01.exponent = uVar9;
  b_01._10_2_ = (short)((uint)local_38 >> 0x10);
  b_01._12_4_ = local_34;
  a_01.mantissa._4_4_ = local_13c;
  uVar8 = local_180;
  uVar4 = local_17c;
  __mulxf3(a_01,b_01);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_134;
  local_48 = local_138;
  local_40 = local_130;
  local_54 = 0x8f76c655;
  local_58 = 0x76678800;
  local_50 = 0x3fe2;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_02.mantissa._0_4_ = &local_118;
  local_128 = local_38;
  local_124 = local_34;
  _local_120 = CONCAT22(uStack_11e,local_30);
  uVar9 = (undefined2)local_38;
  a_02._12_4_ = local_184;
  a_02._8_4_ = local_188;
  b_02.mantissa._4_4_ = local_17c;
  b_02.mantissa._0_4_ = local_180;
  b_02.exponent = uVar9;
  b_02._10_2_ = (short)((uint)local_38 >> 0x10);
  b_02._12_4_ = local_34;
  a_02.mantissa._4_4_ = local_11c;
  uVar8 = local_180;
  uVar4 = local_17c;
  __mulxf3(a_02,b_02);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_114;
  local_48 = local_118;
  local_40 = local_110;
  local_54 = 0x93f27dbb;
  local_58 = 0x1791000;
  local_50 = 0xbfe9;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_03.mantissa._0_4_ = &local_f8;
  local_108 = local_38;
  local_104 = local_34;
  _local_100 = CONCAT22(uStack_fe,local_30);
  uVar9 = (undefined2)local_38;
  a_03._12_4_ = local_184;
  a_03._8_4_ = local_188;
  b_03.mantissa._4_4_ = local_17c;
  b_03.mantissa._0_4_ = local_180;
  b_03.exponent = uVar9;
  b_03._10_2_ = (short)((uint)local_38 >> 0x10);
  b_03._12_4_ = local_34;
  a_03.mantissa._4_4_ = local_fc;
  uVar8 = local_180;
  uVar4 = local_17c;
  __mulxf3(a_03,b_03);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_f4;
  local_48 = local_f8;
  local_40 = local_f0;
  local_54 = 0xd00d00d0;
  local_58 = 0xc711000;
  local_50 = 0x3fef;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_04.mantissa._0_4_ = &local_d8;
  local_e8 = local_38;
  local_e4 = local_34;
  _local_e0 = CONCAT22(uStack_de,local_30);
  uVar9 = (undefined2)local_38;
  a_04._12_4_ = local_184;
  a_04._8_4_ = local_188;
  b_04.mantissa._4_4_ = local_17c;
  b_04.mantissa._0_4_ = local_180;
  b_04.exponent = uVar9;
  b_04._10_2_ = (short)((uint)local_38 >> 0x10);
  b_04._12_4_ = local_34;
  a_04.mantissa._4_4_ = local_dc;
  uVar8 = local_180;
  uVar4 = local_17c;
  __mulxf3(a_04,b_04);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_d4;
  local_48 = local_d8;
  local_40 = local_d0;
  local_54 = 0xb60b60b6;
  local_58 = 0xb608000;
  local_50 = 0xbff5;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_05.mantissa._0_4_ = &local_b8;
  local_c8 = local_38;
  local_c4 = local_34;
  _local_c0 = CONCAT22(uStack_be,local_30);
  uVar9 = (undefined2)local_38;
  a_05._12_4_ = local_184;
  a_05._8_4_ = local_188;
  b_05.mantissa._4_4_ = local_17c;
  b_05.mantissa._0_4_ = local_180;
  b_05.exponent = uVar9;
  b_05._10_2_ = (short)((uint)local_38 >> 0x10);
  b_05._12_4_ = local_34;
  a_05.mantissa._4_4_ = local_bc;
  uVar8 = local_180;
  uVar4 = local_17c;
  __mulxf3(a_05,b_05);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_b4;
  local_48 = local_b8;
  local_40 = local_b0;
  local_54 = 0xaaaaaaaa;
  local_58 = 0xaaaaaa9b;
  local_50 = 0x3ffa;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_06.mantissa._0_4_ = local_88;
  local_a8 = local_38;
  local_a4 = local_34;
  _local_a0 = CONCAT22(uStack_9e,local_30);
  a_06._12_4_ = local_184;
  a_06._8_4_ = local_188;
  b_06.mantissa._4_4_ = local_17c;
  b_06.mantissa._0_4_ = local_180;
  b_06.exponent = (short)local_38;
  b_06._10_2_ = (short)((uint)local_38 >> 0x10);
  b_06._12_4_ = local_34;
  a_06.mantissa._4_4_ = local_9c;
  __mulxf3(a_06,b_06);
  uVar9 = (undefined2)local_188;
  uVar4 = 0;
  uVar5 = 0x3ffe;
  a_07.mantissa._0_4_ = &local_98;
  b_07.exponent = uVar9;
  b_07.mantissa = 0x3ffe;
  b_07._10_2_ = (short)((uint)local_188 >> 0x10);
  b_07._12_4_ = local_184;
  a_07.mantissa._4_4_ = local_184;
  a_07._8_8_ = 0x8000000000000000;
  __mulxf3(a_07,b_07);
  local_54 = 0x80000000;
  local_50 = 0x3fff;
  local_58 = 0;
  local_44 = local_94;
  local_48 = local_98;
  local_40 = local_90 ^ 0x8000;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar5)));
  uVar1 = local_34;
  uVar8 = local_38;
  local_54 = 0x80000000;
  local_50 = 0x3fff;
  local_58 = 0;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_40 = local_30 ^ 0x8000;
  local_44 = local_34;
  local_48 = local_38;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar5)));
  local_44 = local_94;
  local_48 = local_98;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg2(v0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_54 = local_34;
  local_58 = local_38;
  local_50 = local_30;
  local_40 = local_90 ^ 0x8000;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar4,uVar5)));
  uVar5 = local_34;
  uVar4 = local_38;
  a_08.mantissa._0_4_ = &local_78;
  a_08._12_4_ = local_184;
  a_08._8_4_ = local_188;
  b_08.mantissa._4_4_ = local_17c;
  b_08.mantissa._0_4_ = local_180;
  b_08.exponent = local_88._0_2_;
  b_08._10_2_ = local_88._2_2_;
  b_08._12_4_ = local_84;
  a_08.mantissa._4_4_ = local_7c;
  __mulxf3(a_08,b_08);
  a_09.mantissa._4_4_ = puVar7[3];
  uVar9 = (undefined2)*puVar7;
  uVar2 = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  uVar3 = *(undefined4 *)(a.mantissa._4_4_ + 1);
  a_09.mantissa._0_4_ = &local_68;
  b_09.exponent = uVar9;
  b_09.mantissa = a.mantissa._4_4_[1];
  b_09._10_2_ = (short)((uint)*puVar7 >> 0x10);
  b_09._12_4_ = puVar7[1];
  a_09._8_8_ = *a.mantissa._4_4_;
  __mulxf3(a_09,b_09);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg23(s7):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_54 = local_74;
  local_58 = local_78;
  local_50 = local_70;
  local_40 = local_60 ^ 0x8000;
  local_44 = local_64;
  local_48 = local_68;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar2,uVar3)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_54 = uVar5;
  local_58 = uVar4;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg2(v0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_34;
  local_48 = local_38;
  local_40 = local_30;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar2,uVar3)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg2(v0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_34;
  local_48 = local_38;
  local_40 = local_30;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_54 = uVar1;
  local_58 = uVar8;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar9,CONCAT44(uVar2,uVar3)));
  puVar6[1] = local_34;
  *puVar6 = local_38;
  *(ushort *)(puVar6 + 2) = local_30;
  return;
}

