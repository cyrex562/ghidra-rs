
void sinx(f80 x,f80 y,i32 iy)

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
  ushort uVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  int in_a3;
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
  undefined4 uVar4;
  undefined4 uVar5;
  undefined2 uVar6;
  undefined2 uVar7;
  undefined8 local_1f8;
  undefined4 local_1f0;
  undefined4 local_1ec;
  undefined4 local_1e8;
  undefined4 local_1e4;
  undefined4 local_1e0;
  undefined4 local_1dc;
  undefined4 local_1d8;
  undefined4 local_1d4;
  undefined4 local_1d0;
  undefined4 local_1cc;
  undefined8 local_1c8;
  undefined4 local_1c0;
  undefined4 local_1bc;
  undefined4 local_1b8;
  undefined4 local_1b4;
  undefined4 local_1b0;
  undefined4 local_1ac;
  undefined4 local_1a8;
  undefined4 local_1a4;
  undefined2 local_1a0;
  undefined4 local_198;
  undefined4 local_194;
  ushort local_190;
  undefined2 uStack_18e;
  undefined4 local_18c;
  undefined4 local_188;
  undefined4 local_184;
  undefined2 local_180;
  undefined4 local_178;
  undefined4 local_174;
  ushort local_170;
  undefined2 uStack_16e;
  undefined4 local_16c;
  undefined4 local_168;
  undefined4 local_164;
  undefined2 local_160;
  undefined4 local_158;
  undefined4 local_154;
  ushort local_150;
  undefined2 uStack_14e;
  undefined4 local_14c;
  undefined4 local_148;
  undefined4 local_144;
  undefined2 local_140;
  undefined4 local_138;
  undefined4 local_134;
  ushort local_130;
  undefined2 uStack_12e;
  undefined4 local_12c;
  undefined4 local_128;
  undefined4 local_124;
  undefined2 local_120;
  undefined4 local_118;
  undefined4 local_114;
  ushort local_110;
  undefined2 uStack_10e;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  undefined2 local_100;
  undefined4 local_f8;
  undefined4 local_f4;
  ushort local_f0;
  undefined2 uStack_ee;
  undefined4 local_ec;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined2 local_e0;
  undefined4 local_d8;
  undefined4 local_d4;
  ushort local_d0;
  undefined2 uStack_ce;
  undefined4 local_cc;
  undefined4 local_c8;
  undefined4 local_c4;
  undefined2 local_c0;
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
  undefined4 local_88;
  undefined4 local_84;
  ushort local_80;
  undefined2 uStack_7e;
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
  
                    /* Unresolved local var: f80 z@[DW_OP_breg29(sp): +48]
                       Unresolved local var: f80 v@[DW_OP_breg29(sp): +96]
                       Unresolved local var: f64 S2@[???]
                       Unresolved local var: f64 S3@[???]
                       Unresolved local var: f64 S4@[???]
                       Unresolved local var: f64 S5@[???]
                       Unresolved local var: f64 S6@[???]
                       Unresolved local var: f64 S7@[???]
                       Unresolved local var: f64 S8@[???]
                       Unresolved local var: f80 r@[???] */
  puVar3 = (undefined4 *)
           CONCAT22((short)((uint)register0x00000018 >> 0x10),(short)((unkuint10)x >> 0x40));
  a.mantissa._4_4_ = (undefined8 *)((unkuint10)x >> 0x20);
  puVar2 = SUB104(x,0);
  local_1e0 = *(undefined4 *)(a.mantissa._4_4_ + 1);
  a.mantissa._0_4_ = &local_1f8;
  local_1e8 = *(undefined4 *)a.mantissa._4_4_;
  local_1dc = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  local_1e4 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  local_1d8 = *(undefined4 *)a.mantissa._4_4_;
  local_1d4 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  local_1d0 = *(undefined4 *)(a.mantissa._4_4_ + 1);
  local_1cc = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  b.exponent = (short)*(undefined4 *)a.mantissa._4_4_;
  b.mantissa = a.mantissa._4_4_[1];
  b._10_2_ = (short)((uint)*(undefined4 *)a.mantissa._4_4_ >> 0x10);
  b._12_4_ = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  a._8_8_ = *a.mantissa._4_4_;
  __mulxf3(a,b);
  local_1ac = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  a_00.mantissa._0_4_ = &local_1c8;
  local_1b0 = *(undefined4 *)(a.mantissa._4_4_ + 1);
  local_1b4 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  local_1b8 = *(undefined4 *)a.mantissa._4_4_;
  a_00.mantissa._4_4_ = *(undefined4 *)((int)a.mantissa._4_4_ + 0xc);
  b_00.mantissa._4_4_ = local_1ec;
  b_00.mantissa._0_4_ = local_1f0;
  b_00.exponent = (short)*(undefined4 *)a.mantissa._4_4_;
  b_00._10_2_ = (short)((uint)*(undefined4 *)a.mantissa._4_4_ >> 0x10);
  b_00._12_4_ = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
  a_00._8_8_ = local_1f8;
  __mulxf3(a_00,b_00);
  a_01.mantissa._0_4_ = &local_1a8;
  uVar6 = 0x2000;
  b_01.mantissa._4_4_ = local_1ec;
  b_01.mantissa._0_4_ = local_1f0;
  b_01.exponent = 0x2000;
  b_01._10_2_ = 0x59fb;
  b_01._12_4_ = 0xbc9b9750;
  a_01.mantissa._4_4_ = 0x3fce;
  a_01._8_8_ = local_1f8;
  uVar4 = local_1f0;
  uVar5 = local_1ec;
  __mulxf3(a_01,b_01);
  local_58 = 0xd9700000;
  local_54 = 0xd72175e8;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_1a4;
  local_48 = local_1a8;
  local_40 = local_1a0;
  local_50 = 0xbfd6;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_02.mantissa._0_4_ = &local_188;
  local_198 = local_38;
  local_194 = local_34;
  _local_190 = CONCAT22(uStack_18e,local_30);
  uVar6 = (undefined2)local_38;
  b_02.mantissa._4_4_ = local_1ec;
  b_02.mantissa._0_4_ = local_1f0;
  b_02.exponent = uVar6;
  b_02._10_2_ = (short)((uint)local_38 >> 0x10);
  b_02._12_4_ = local_34;
  a_02.mantissa._4_4_ = local_18c;
  a_02._8_8_ = local_1f8;
  uVar4 = local_1f0;
  uVar5 = local_1ec;
  __mulxf3(a_02,b_02);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_184;
  local_48 = local_188;
  local_40 = local_180;
  local_54 = 0xb09215c8;
  local_58 = 0x121da800;
  local_50 = 0x3fde;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_03.mantissa._0_4_ = &local_168;
  local_178 = local_38;
  local_174 = local_34;
  _local_170 = CONCAT22(uStack_16e,local_30);
  uVar6 = (undefined2)local_38;
  b_03.mantissa._4_4_ = local_1ec;
  b_03.mantissa._0_4_ = local_1f0;
  b_03.exponent = uVar6;
  b_03._10_2_ = (short)((uint)local_38 >> 0x10);
  b_03._12_4_ = local_34;
  a_03.mantissa._4_4_ = local_16c;
  a_03._8_8_ = local_1f8;
  uVar4 = local_1f0;
  uVar5 = local_1ec;
  __mulxf3(a_03,b_03);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_164;
  local_48 = local_168;
  local_40 = local_160;
  local_54 = 0xd7322b27;
  local_58 = 0x8b656800;
  local_50 = 0xbfe5;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_04.mantissa._0_4_ = &local_148;
  local_158 = local_38;
  local_154 = local_34;
  _local_150 = CONCAT22(uStack_14e,local_30);
  uVar6 = (undefined2)local_38;
  b_04.mantissa._4_4_ = local_1ec;
  b_04.mantissa._0_4_ = local_1f0;
  b_04.exponent = uVar6;
  b_04._10_2_ = (short)((uint)local_38 >> 0x10);
  b_04._12_4_ = local_34;
  a_04.mantissa._4_4_ = local_14c;
  a_04._8_8_ = local_1f8;
  uVar4 = local_1f0;
  uVar5 = local_1ec;
  __mulxf3(a_04,b_04);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_144;
  local_48 = local_148;
  local_40 = local_140;
  local_54 = 0xb8ef1d2a;
  local_58 = 0xab07b800;
  local_50 = 0x3fec;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_05.mantissa._0_4_ = &local_128;
  local_138 = local_38;
  local_134 = local_34;
  _local_130 = CONCAT22(uStack_12e,local_30);
  uVar6 = (undefined2)local_38;
  b_05.mantissa._4_4_ = local_1ec;
  b_05.mantissa._0_4_ = local_1f0;
  b_05.exponent = uVar6;
  b_05._10_2_ = (short)((uint)local_38 >> 0x10);
  b_05._12_4_ = local_34;
  a_05.mantissa._4_4_ = local_12c;
  a_05._8_8_ = local_1f8;
  uVar4 = local_1f0;
  uVar5 = local_1ec;
  __mulxf3(a_05,b_05);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_124;
  local_48 = local_128;
  local_40 = local_120;
  local_54 = 0xd00d00d0;
  local_58 = 0xcfc0800;
  local_50 = 0xbff2;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_06.mantissa._0_4_ = &local_108;
  local_118 = local_38;
  local_114 = local_34;
  _local_110 = CONCAT22(uStack_10e,local_30);
  uVar6 = (undefined2)local_38;
  b_06.mantissa._4_4_ = local_1ec;
  b_06.mantissa._0_4_ = local_1f0;
  b_06.exponent = uVar6;
  b_06._10_2_ = (short)((uint)local_38 >> 0x10);
  b_06._12_4_ = local_34;
  a_06.mantissa._4_4_ = local_10c;
  a_06._8_8_ = local_1f8;
  uVar4 = local_1f0;
  uVar5 = local_1ec;
  __mulxf3(a_06,b_06);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
  local_44 = local_104;
  local_48 = local_108;
  local_40 = local_100;
  local_54 = 0x88888888;
  local_58 = 0x88888800;
  local_50 = 0x3ff8;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
  uVar1 = local_30;
  uVar5 = local_34;
  uVar4 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar6 = (undefined2)local_38;
  uVar7 = (undefined2)((uint)local_38 >> 0x10);
  if (in_a3 == 0) {
    local_f8 = local_38;
    _local_f0 = CONCAT22(uStack_ee,local_30);
    local_f4 = local_34;
    a_11.mantissa._0_4_ = &local_e8;
    b_11.mantissa._4_4_ = local_1ec;
    b_11.mantissa._0_4_ = local_1f0;
    b_11.exponent = uVar6;
    b_11._10_2_ = uVar7;
    b_11._12_4_ = local_34;
    a_11.mantissa._4_4_ = local_ec;
    a_11._8_8_ = local_1f8;
    __mulxf3(a_11,b_11);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_44 = local_e4;
    local_48 = local_e8;
    local_40 = local_e0;
    local_54 = 0xaaaaaaaa;
    local_58 = 0xaaaaaaab;
    local_50 = 0xbffc;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar6,CONCAT44(local_1ec,local_1f0)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    a_12.mantissa._0_4_ = &local_c8;
    local_d8 = local_38;
    local_d4 = local_34;
    _local_d0 = CONCAT22(uStack_ce,local_30);
    uVar6 = (undefined2)local_38;
    b_12.mantissa._4_4_ = local_1bc;
    b_12.mantissa._0_4_ = local_1c0;
    b_12.exponent = uVar6;
    b_12._10_2_ = (short)((uint)local_38 >> 0x10);
    b_12._12_4_ = local_34;
    a_12.mantissa._4_4_ = local_cc;
    a_12._8_8_ = local_1c8;
    __mulxf3(a_12,b_12);
    local_50 = *(ushort *)(a.mantissa._4_4_ + 1);
    local_58 = *(undefined4 *)a.mantissa._4_4_;
    local_54 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_44 = local_c4;
    local_48 = local_c8;
    local_40 = local_c0;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg2(v0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar6,CONCAT44(local_1bc,local_1c0)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  }
  else {
    a_07.mantissa._4_4_ = puVar3[1];
    a_07.mantissa._0_4_ = &local_b8;
    b_07.exponent = (short)*puVar3;
    b_07.mantissa = 0x3ffe;
    b_07._10_2_ = (short)((uint)*puVar3 >> 0x10);
    b_07._12_4_ = a_07.mantissa._4_4_;
    a_07._8_8_ = 0x8000000000000000;
    __mulxf3(a_07,b_07);
    local_a4 = uVar5;
    local_a8 = uVar4;
    _local_a0 = CONCAT22(uStack_9e,uVar1);
    a_08.mantissa._0_4_ = &local_98;
    b_08.mantissa._4_4_ = local_1bc;
    b_08.mantissa._0_4_ = local_1c0;
    b_08.exponent = uVar6;
    b_08._10_2_ = uVar7;
    b_08._12_4_ = uVar5;
    a_08.mantissa._4_4_ = local_9c;
    a_08._8_8_ = local_1c8;
    uVar4 = local_1c0;
    uVar5 = local_1bc;
    __mulxf3(a_08,b_08);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg21(s5):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_54 = local_b4;
    local_58 = local_b8;
    local_50 = local_b0;
    local_40 = local_90 ^ 0x8000;
    local_44 = local_94;
    local_48 = local_98;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar6,CONCAT44(uVar5,uVar4)));
    a_09.mantissa._0_4_ = &local_78;
    local_88 = local_38;
    local_84 = local_34;
    _local_80 = CONCAT22(uStack_7e,local_30);
    uVar6 = (undefined2)local_38;
    b_09.mantissa._4_4_ = local_1ec;
    b_09.mantissa._0_4_ = local_1f0;
    b_09.exponent = uVar6;
    b_09._10_2_ = (short)((uint)local_38 >> 0x10);
    b_09._12_4_ = local_34;
    a_09.mantissa._4_4_ = local_7c;
    a_09._8_8_ = local_1f8;
    __mulxf3(a_09,b_09);
    local_48 = *puVar3;
    local_44 = puVar3[1];
    local_40 = *(ushort *)(puVar3 + 2) ^ 0x8000;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_54 = local_74;
    local_58 = local_78;
    local_50 = local_70;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar6,CONCAT44(local_1ec,local_1f0)));
    uVar1 = local_30;
    uVar5 = local_34;
    uVar4 = local_38;
    a_10.mantissa._0_4_ = &local_68;
    uVar6 = 0xaaab;
    b_10.mantissa._4_4_ = local_1bc;
    b_10.mantissa._0_4_ = local_1c0;
    b_10.exponent = 0xaaab;
    b_10._10_2_ = 0xaaaa;
    b_10._12_4_ = 0xaaaaaaaa;
    a_10.mantissa._4_4_ = 0xbffc;
    a_10._8_8_ = local_1c8;
    __mulxf3(a_10,b_10);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg20(s4):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_54 = uVar5;
    local_58 = uVar4;
    local_50 = uVar1;
    local_40 = local_60 ^ 0x8000;
    local_44 = local_64;
    local_48 = local_68;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar6,CONCAT44(local_1bc,local_1c0)));
    local_50 = *(ushort *)(a.mantissa._4_4_ + 1);
    local_58 = *(undefined4 *)a.mantissa._4_4_;
    local_54 = *(undefined4 *)((int)a.mantissa._4_4_ + 4);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = local_30 ^ 0x8000;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg8(t0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
    local_44 = local_34;
    local_48 = local_38;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar6,CONCAT44(local_1bc,local_1c0)));
  }
  *puVar2 = local_38;
  *(ushort *)(puVar2 + 2) = local_30;
  puVar2[1] = local_34;
  return;
}

