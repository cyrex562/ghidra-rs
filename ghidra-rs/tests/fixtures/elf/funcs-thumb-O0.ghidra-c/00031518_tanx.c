
void tanx(f80 x_,f80 y_,i32 odd)

{
  ushort uVar1;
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
  compiler_rt_f80__struct_2_Abi b_13;
  compiler_rt_f80__struct_2_Abi b_14;
  compiler_rt_f80__struct_2_Abi b_15;
  compiler_rt_f80__struct_2_Abi b_16;
  compiler_rt_f80__struct_2_Abi b_17;
  compiler_rt_f80__struct_2_Abi b_18;
  compiler_rt_f80__struct_2_Abi b_19;
  compiler_rt_f80__struct_2_Abi b_20;
  compiler_rt_f80__struct_2_Abi b_21;
  compiler_rt_f80__struct_2_Abi b_22;
  compiler_rt_f80__struct_2_Abi b_23;
  compiler_rt_f80__struct_2_Abi b_24;
  compiler_rt_f80__struct_2_Abi b_25;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  uint *puVar9;
  short sVar10;
  uint *in_r1;
  uint uVar11;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  undefined4 extraout_r1_03;
  undefined4 *in_r2;
  uint uVar12;
  uint extraout_r2;
  int in_r3;
  uint uVar13;
  uint uVar14;
  ushort uVar15;
  undefined4 uVar16;
  uint uVar17;
  uint uVar18;
  bool bVar19;
  undefined8 uVar20;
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
  compiler_rt_f80__struct_2_Abi a_13;
  compiler_rt_f80__struct_2_Abi a_14;
  compiler_rt_f80__struct_2_Abi a_15;
  compiler_rt_f80__struct_2_Abi a_16;
  compiler_rt_f80__struct_2_Abi a_17;
  compiler_rt_f80__struct_2_Abi a_18;
  compiler_rt_f80__struct_2_Abi a_19;
  compiler_rt_f80__struct_2_Abi a_20;
  compiler_rt_f80__struct_2_Abi a_21;
  compiler_rt_f80__struct_2_Abi a_22;
  compiler_rt_f80__struct_2_Abi a_23;
  compiler_rt_f80__struct_2_Abi a_24;
  compiler_rt_f80__struct_2_Abi a_25;
  undefined4 local_258;
  undefined4 local_250;
  undefined4 local_228;
  undefined4 local_224;
  undefined4 local_220;
  undefined4 local_21c;
  undefined8 local_218;
  undefined4 uStack_210;
  undefined4 uStack_20c;
  undefined4 local_208;
  undefined4 local_204;
  undefined2 local_200;
  undefined4 local_1f8;
  undefined4 local_1f4;
  undefined2 local_1f0;
  undefined4 local_1e8;
  undefined4 local_1e4;
  undefined2 local_1e0;
  undefined4 local_1d8;
  undefined4 local_1d4;
  undefined2 local_1d0;
  undefined4 local_1c8;
  undefined4 local_1c4;
  undefined2 local_1c0;
  undefined4 local_1b8;
  undefined4 local_1b4;
  undefined2 local_1b0;
  undefined4 local_1a8;
  undefined4 local_1a4;
  undefined2 local_1a0;
  undefined4 local_198;
  undefined4 local_194;
  undefined2 local_190;
  undefined4 local_188;
  undefined4 local_184;
  undefined2 local_180;
  undefined4 local_178;
  undefined4 local_174;
  undefined2 local_170;
  undefined4 local_168;
  undefined4 local_164;
  undefined2 local_160;
  undefined4 local_158;
  undefined4 local_154;
  undefined2 local_150;
  undefined4 local_148;
  undefined4 local_144;
  undefined2 local_140;
  undefined4 local_138;
  undefined4 local_134;
  undefined2 local_130;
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
  undefined4 local_e0;
  undefined4 local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  ushort local_d0;
  undefined4 local_c8;
  undefined4 local_c4;
  ushort local_c0;
  uint local_b8;
  uint uStack_b4;
  ushort local_b0;
  uint local_a8;
  uint local_a4;
  uint uStack_a0;
  undefined4 uStack_9c;
  undefined4 local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  undefined2 local_80;
  undefined4 local_78;
  undefined4 local_74;
  undefined2 local_70;
  undefined4 local_68;
  undefined4 local_64;
  undefined2 local_60;
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
                    /* Unresolved local var: f64 T9@[???]
                       Unresolved local var: f64 T11@[???]
                       Unresolved local var: f64 T13@[???]
                       Unresolved local var: f64 T15@[???]
                       Unresolved local var: f64 T17@[???]
                       Unresolved local var: f64 T19@[???]
                       Unresolved local var: f64 T21@[???]
                       Unresolved local var: f64 T23@[???]
                       Unresolved local var: f64 T25@[???]
                       Unresolved local var: f64 T27@[???]
                       Unresolved local var: f64 T29@[???]
                       Unresolved local var: f64 T31@[???]
                       Unresolved local var: f64 T33@[???]
                       Unresolved local var: f80 x@[???]
                       Unresolved local var: f80 y@[???]
                       Unresolved local var: i8 sign@[???]
                       Unresolved local var: bool big@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: f80 w@[???]
                       Unresolved local var: f80 r@[???]
                       Unresolved local var: f80 v@[???]
                       Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: f80 t@[???] */
  uVar14 = *in_r1;
  uVar13 = in_r1[1];
  uVar7 = *(uint *)((int)in_r1 + 10);
  uVar16 = *in_r2;
  local_258 = in_r2[1];
  uVar15 = *(ushort *)(in_r2 + 2);
  uVar12 = (uint)*(ushort *)((int)in_r1 + 0xe);
  uVar1 = (ushort)in_r1[2];
  uVar18 = (uint)(short)uVar1;
  uVar11 = uVar1 & 0x7fff;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if ((uVar11 != 0x7fff) || (uVar14 == 0 && uVar13 == 0x80000000)) {
    uVar8 = uVar14 ^ 0x6277c45d | uVar13 ^ 0xaca18bd6;
    bVar19 = uVar8 == 0;
    if (bVar19) {
      uVar8 = 0x3ffe;
    }
                    /* Unresolved local var: u80 b_fraction@[???] */
    if ((bVar19 && uVar11 == uVar8) ||
       (0x3ffd < uVar11 &&
        (uint)(uVar13 < 0xaca18bd6 || 0xaca18bd6 - uVar13 < (uint)(uVar14 < 0x6277c45d)) <=
        0x3ffe - uVar11)) {
      local_54 = 0xc90fdaa2;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_58 = 0x2168c235;
      local_50 = 0x3ffe;
      bVar19 = (uVar1 & 0x7fff) == 0;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      if ((uVar14 == 0 && bVar19) && uVar13 == 0) {
        uVar11 = uVar18;
      }
      local_40 = (ushort)uVar11 ^ 0x8000;
      bVar4 = uVar14 != 0;
      bVar19 = !bVar19;
      bVar2 = uVar13 != 0;
      local_48 = uVar14;
      local_44 = uVar13;
      add_f80(x_,y_);
      uVar1 = local_30;
      uVar12 = local_34;
      uVar11 = local_38;
      local_54 = 0xece675d1;
      local_58 = 0xfc8f8cbb;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_50 = 0xbfbc;
      local_250 = 0;
      bVar3 = ((bVar4 || bVar19) || bVar2) && (int)uVar18 < 0;
      if ((!bVar4 && !bVar19) && !bVar2 || (int)uVar18 >= 0) {
        uVar15 = uVar15 ^ 0x8000;
      }
      local_48 = uVar16;
      local_44 = local_258;
      local_40 = uVar15;
      add_f80(x_,y_);
      local_48 = local_38;
      local_44 = local_34;
      local_40 = local_30;
      local_58 = uVar11;
      local_54 = uVar12;
      local_50 = uVar1;
      add_f80(x_,y_);
      uVar7 = 1;
      bVar19 = true;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
      uVar18 = (uint)local_30;
      local_258 = 0;
      uVar15 = 0;
      uVar12 = extraout_r2;
      uVar13 = local_34;
      uVar14 = local_38;
      goto LAB_00031704;
    }
  }
  bVar3 = false;
  bVar19 = false;
  local_250 = uVar16;
LAB_00031704:
  a.mantissa._4_4_ = uVar12 << 0x10 | uVar7 >> 0x10;
  a.mantissa._0_4_ = &local_228;
  b.mantissa._4_4_ = a.mantissa._4_4_;
  b.mantissa._0_4_ = (uVar18 & 0xffff) + uVar7 * 0x10000;
  b._8_4_ = uVar14;
  b._12_4_ = uVar13;
  a._12_4_ = uVar13;
  a._8_4_ = uVar14;
  __mulxf3(a,b);
  a_00.mantissa._0_4_ = &local_218;
  a_00._12_4_ = local_224;
  a_00._8_4_ = local_228;
  b_00.mantissa._4_4_ = local_21c;
  b_00.mantissa._0_4_ = local_220;
  b_00._8_4_ = local_228;
  b_00._12_4_ = local_224;
  a_00.mantissa._4_4_ = local_21c;
  __mulxf3(a_00,b_00);
  a_01.mantissa._0_4_ = &local_208;
  b_01.mantissa._4_4_ = uStack_20c;
  b_01.mantissa._0_4_ = uStack_210;
  b_01._8_4_ = 0x643f800;
  b_01._12_4_ = 0x9c1aa1b6;
  a_01.mantissa._4_4_ = 0x643f800;
  a_01._8_8_ = local_218;
  __mulxf3(a_01,b_01);
  local_48 = local_208;
  local_54 = 0x835ac8a0;
  local_58 = 0xd3659800;
  local_44 = local_204;
  local_40 = local_200;
  local_50 = 0x3fee;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_02.mantissa._0_4_ = &local_1f8;
  b_02.mantissa._4_4_ = uStack_20c;
  b_02.mantissa._0_4_ = uStack_210;
  b_02._8_4_ = local_38;
  b_02._12_4_ = local_34;
  a_02.mantissa._4_4_ = local_34;
  a_02._8_8_ = local_218;
  __mulxf3(a_02,b_02);
  local_48 = local_1f8;
  local_54 = 0x97af2b1f;
  local_58 = 0x2a43f000;
  local_44 = local_1f4;
  local_40 = local_1f0;
  local_50 = 0x3fef;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_03.mantissa._0_4_ = &local_1e8;
  b_03.mantissa._4_4_ = uStack_20c;
  b_03.mantissa._0_4_ = uStack_210;
  b_03._8_4_ = local_38;
  b_03._12_4_ = local_34;
  a_03.mantissa._4_4_ = local_34;
  a_03._8_8_ = local_218;
  __mulxf3(a_03,b_03);
  local_48 = local_1e8;
  local_54 = 0xcbbf7e13;
  local_58 = 0x4037a000;
  local_44 = local_1e4;
  local_40 = local_1e0;
  local_50 = 0x3ff1;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_04.mantissa._0_4_ = &local_1d8;
  b_04.mantissa._4_4_ = uStack_20c;
  b_04.mantissa._0_4_ = uStack_210;
  b_04._8_4_ = local_38;
  b_04._12_4_ = local_34;
  a_04.mantissa._4_4_ = local_34;
  a_04._8_8_ = local_218;
  __mulxf3(a_04,b_04);
  local_48 = local_1d8;
  local_54 = 0x9aac9ac3;
  local_58 = 0x42dc1800;
  local_44 = local_1d4;
  local_40 = local_1d0;
  local_50 = 0x3ff4;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_05.mantissa._0_4_ = &local_1c8;
  b_05.mantissa._4_4_ = uStack_20c;
  b_05.mantissa._0_4_ = uStack_210;
  b_05._8_4_ = local_38;
  b_05._12_4_ = local_34;
  a_05.mantissa._4_4_ = local_34;
  a_05._8_8_ = local_218;
  __mulxf3(a_05,b_05);
  local_48 = local_1c8;
  local_54 = 0xeb69e8c2;
  local_58 = 0xebffc000;
  local_44 = local_1c4;
  local_40 = local_1c0;
  local_50 = 0x3ff6;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_06.mantissa._0_4_ = &local_1b8;
  b_06.mantissa._4_4_ = uStack_20c;
  b_06.mantissa._0_4_ = uStack_210;
  b_06._8_4_ = local_38;
  b_06._12_4_ = local_34;
  a_06.mantissa._4_4_ = local_34;
  a_06._8_8_ = local_218;
  __mulxf3(a_06,b_06);
  local_48 = local_1b8;
  local_54 = 0xb327a441;
  local_58 = 0x660e1000;
  local_44 = local_1b4;
  local_40 = local_1b0;
  local_50 = 0x3ff9;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_07.mantissa._0_4_ = &local_1a8;
  b_07.mantissa._4_4_ = uStack_20c;
  b_07.mantissa._0_4_ = uStack_210;
  b_07._8_4_ = local_38;
  b_07._12_4_ = local_34;
  a_07.mantissa._4_4_ = local_34;
  a_07._8_8_ = local_218;
  __mulxf3(a_07,b_07);
  local_48 = local_1a8;
  local_54 = 0x88888888;
  local_58 = 0x888893c3;
  local_44 = local_1a4;
  local_40 = local_1a0;
  local_50 = 0x3ffc;
  add_f80(x_,y_);
  uVar1 = local_30;
  uVar12 = local_34;
  uVar11 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_08.mantissa._0_4_ = &local_198;
  b_08.mantissa._4_4_ = uStack_20c;
  b_08.mantissa._0_4_ = uStack_210;
  b_08._8_4_ = 0xd25ac800;
  b_08._12_4_ = 0xdad5f79d;
  a_08.mantissa._4_4_ = 0xdad5f79d;
  a_08._8_8_ = local_218;
  __mulxf3(a_08,b_08);
  local_48 = local_198;
  local_54 = 0xa2606c06;
  local_58 = 0x6344b000;
  local_44 = local_194;
  local_40 = local_190;
  local_50 = 0x3fec;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_09.mantissa._0_4_ = &local_188;
  b_09.mantissa._4_4_ = uStack_20c;
  b_09.mantissa._0_4_ = uStack_210;
  b_09._8_4_ = local_38;
  b_09._12_4_ = local_34;
  a_09.mantissa._4_4_ = local_34;
  a_09._8_8_ = local_218;
  __mulxf3(a_09,b_09);
  local_48 = local_188;
  local_54 = 0xa13ad04d;
  local_58 = 0x9e756000;
  local_44 = local_184;
  local_40 = local_180;
  local_50 = 0x3ff0;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_10.mantissa._0_4_ = &local_178;
  b_10.mantissa._4_4_ = uStack_20c;
  b_10.mantissa._0_4_ = uStack_210;
  b_10._8_4_ = local_38;
  b_10._12_4_ = local_34;
  a_10.mantissa._4_4_ = local_34;
  a_10._8_8_ = local_218;
  __mulxf3(a_10,b_10);
  local_48 = local_178;
  local_54 = 0xfab12101;
  local_58 = 0x35adf000;
  local_44 = local_174;
  local_40 = local_170;
  local_50 = 0x3ff2;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_11.mantissa._0_4_ = &local_168;
  b_11.mantissa._4_4_ = uStack_20c;
  b_11.mantissa._0_4_ = uStack_210;
  b_11._8_4_ = local_38;
  b_11._12_4_ = local_34;
  a_11.mantissa._4_4_ = local_34;
  a_11._8_8_ = local_218;
  __mulxf3(a_11,b_11);
  local_48 = local_168;
  local_54 = 0xbed1aa55;
  local_58 = 0x1fcb5800;
  local_44 = local_164;
  local_40 = local_160;
  local_50 = 0x3ff5;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_12.mantissa._0_4_ = &local_158;
  b_12.mantissa._4_4_ = uStack_20c;
  b_12.mantissa._0_4_ = uStack_210;
  b_12._8_4_ = local_38;
  b_12._12_4_ = local_34;
  a_12.mantissa._4_4_ = local_34;
  a_12._8_8_ = local_218;
  __mulxf3(a_12,b_12);
  local_48 = local_158;
  local_54 = 0x91371aae;
  local_58 = 0xbb09000;
  local_44 = local_154;
  local_40 = local_150;
  local_50 = 0x3ff8;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_13.mantissa._0_4_ = &local_148;
  b_13.mantissa._4_4_ = uStack_20c;
  b_13.mantissa._0_4_ = uStack_210;
  b_13._8_4_ = local_38;
  b_13._12_4_ = local_34;
  a_13.mantissa._4_4_ = local_34;
  a_13._8_8_ = local_218;
  __mulxf3(a_13,b_13);
  local_48 = local_148;
  local_54 = 0xdd0dd0dd;
  local_58 = 0xdc13ba2;
  local_44 = local_144;
  local_40 = local_140;
  local_50 = 0x3ffa;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_14.mantissa._0_4_ = &local_138;
  b_14.mantissa._4_4_ = local_21c;
  b_14.mantissa._0_4_ = local_220;
  b_14._8_4_ = local_38;
  b_14._12_4_ = local_34;
  a_14.mantissa._4_4_ = local_34;
  a_14._12_4_ = local_224;
  a_14._8_4_ = local_228;
  __mulxf3(a_14,b_14);
  a_15.mantissa._0_4_ = &local_128;
  b_15.mantissa._4_4_ = local_21c;
  b_15.mantissa._0_4_ = local_220;
  b_15._8_4_ = uVar14;
  b_15._12_4_ = uVar13;
  a_15.mantissa._4_4_ = a_14.mantissa._4_4_;
  a_15._12_4_ = local_224;
  a_15._8_4_ = local_228;
  __mulxf3(a_15,b_15);
  local_48 = local_138;
  local_54 = uVar12;
  local_58 = uVar11;
  local_50 = uVar1;
  a_16._12_4_ = local_124;
  a_16._8_4_ = local_128;
  local_44 = local_134;
  local_40 = local_130;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_16.mantissa._0_4_ = &local_118;
  b_16.mantissa._4_4_ = local_11c;
  b_16.mantissa._0_4_ = local_120;
  b_16._8_4_ = local_38;
  b_16._12_4_ = local_34;
  a_16.mantissa._4_4_ = local_34;
  __mulxf3(a_16,b_16);
  local_54 = local_114;
  local_58 = local_118;
  local_50 = local_110;
  local_44 = local_258;
  local_48 = local_250;
  local_40 = uVar15;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_17.mantissa._0_4_ = &local_108;
  b_17.mantissa._4_4_ = local_21c;
  b_17.mantissa._0_4_ = local_220;
  b_17._8_4_ = local_38;
  b_17._12_4_ = local_34;
  a_17.mantissa._4_4_ = local_34;
  a_17._12_4_ = local_224;
  a_17._8_4_ = local_228;
  __mulxf3(a_17,b_17);
  local_44 = local_104;
  local_48 = local_108;
  local_40 = local_100;
  local_54 = local_258;
  local_58 = local_250;
  local_50 = uVar15;
  add_f80(x_,y_);
  uVar15 = local_30;
  uVar12 = local_34;
  uVar11 = local_38;
  a_18.mantissa._0_4_ = &local_f8;
  b_18._8_4_ = local_128;
  b_18.mantissa = 0x3ffd;
  b_18._12_4_ = local_124;
  a_18.mantissa._4_4_ = extraout_r1;
  a_18._8_8_ = 0xaaaaaaaaaaaaaaa5;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  __mulxf3(a_18,b_18);
  local_44 = local_f4;
  local_48 = local_f8;
  local_40 = local_f0;
  local_54 = uVar12;
  local_58 = uVar11;
  local_50 = uVar15;
  add_f80(x_,y_);
  uVar1 = local_30;
  uVar7 = local_34;
  uVar11 = local_38;
  uVar15 = (ushort)uVar18;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_44 = local_34;
  local_48 = local_38;
  local_40 = local_30;
  local_58 = uVar14;
  local_54 = uVar13;
  local_50 = uVar15;
  add_f80(x_,y_);
  uVar6 = local_30;
  uVar18 = local_34;
  uVar12 = local_38;
  a_19._12_4_ = local_34;
  a_19._8_4_ = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if (bVar19) {
    a_19.mantissa._0_4_ = &local_e8;
    b_19._8_4_ = local_38;
    b_19.mantissa = (ulonglong)(uint)local_30;
    b_19._12_4_ = local_34;
    a_19.mantissa._4_4_ = extraout_r1_00;
    __mulxf3(a_19,b_19);
    uVar8 = in_r3 * -2 + 1;
    local_54 = uVar18;
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
    if ((int)uVar8 < 0) {
      uVar8 = -uVar8;
    }
    local_58 = uVar12;
    local_50 = uVar6;
                    /* Unresolved local var: u7 shift_amt@[???] */
    sVar10 = -0x4001;
    if (in_r3 == 0) {
      sVar10 = 0x3fff;
    }
    sVar10 = sVar10 + (short)(uVar8 >> 1);
    local_44 = 0x80000000;
    local_48 = 0;
    local_40 = sVar10;
    add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    a_20.mantissa._0_4_ = &local_d8;
    b_20.mantissa._4_4_ = local_dc;
    b_20.mantissa._0_4_ = local_e0;
    b_20._8_4_ = local_38;
    b_20._12_4_ = local_34;
    a_20.mantissa._4_4_ = local_34;
    a_20._12_4_ = local_e4;
    a_20._8_4_ = local_e8;
    __divxf3(a_20,b_20);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_d8;
    local_40 = local_d0 ^ 0x8000;
    local_44 = local_d4;
    local_54 = uVar7;
    local_58 = uVar11;
    local_50 = uVar1;
    add_f80(x_,y_);
    local_48 = local_38;
    local_44 = local_34;
    local_40 = local_30;
    local_58 = uVar14;
    local_54 = uVar13;
    local_50 = uVar15;
    add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    a_21.mantissa._0_4_ = &local_c8;
    b_21._8_4_ = local_38;
    b_21.mantissa = 0x4000;
    b_21._12_4_ = local_34;
    a_21.mantissa._4_4_ = local_34;
    a_21._8_8_ = 0x8000000000000000;
    __mulxf3(a_21,b_21);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_c8;
    local_40 = local_c0 ^ 0x8000;
    local_44 = local_c4;
    local_54 = 0x80000000;
    local_58 = 0;
    local_50 = sVar10;
    add_f80(x_,y_);
    if (bVar3) {
      local_b8 = local_38;
      uStack_b4 = local_34;
      puVar9 = &local_b8;
      local_b0 = local_30 ^ 0x8000;
    }
    else {
      local_a8 = local_38;
      local_a4 = local_34;
      uStack_a0 = (uint)local_30;
      uStack_9c = 0;
      puVar9 = &local_a8;
    }
    uVar20 = *(undefined8 *)(puVar9 + 2);
    *(undefined8 *)odd = *(undefined8 *)puVar9;
    *(undefined8 *)(odd + 8) = uVar20;
    return;
  }
  if (in_r3 == 0) {
    *(uint *)odd = local_38;
    *(uint *)(odd + 4) = local_34;
    *(uint *)(odd + 8) = (uint)local_30;
    *(undefined4 *)(odd + 0xc) = 0;
    return;
  }
  local_44 = 0x80000000;
  local_48 = 0;
  local_40 = 0x401f;
  local_54 = local_34;
  local_58 = local_38;
  local_50 = local_30;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_58 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_44 = 0x80000000;
  local_48 = 0;
  local_54 = local_34;
  local_50 = local_30;
  local_40 = 0xc01f;
  add_f80(x_,y_);
  uVar5 = local_34;
  uVar8 = local_38;
  local_58 = local_38;
  local_40 = uVar15 ^ 0x8000;
  local_54 = local_34;
  local_50 = local_30;
  local_48 = uVar14;
  local_44 = uVar13;
  add_f80(x_,y_);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_48 = local_38;
  local_40 = local_30 ^ 0x8000;
  local_44 = local_34;
  local_54 = uVar7;
  local_58 = uVar11;
  local_50 = uVar1;
  add_f80(x_,y_);
  uVar14 = local_34;
  uVar11 = local_38;
  a_22.mantissa._0_4_ = &local_98;
  b_22._8_4_ = uVar12;
  b_22.mantissa = 0xbfff;
  b_22._12_4_ = uVar18;
  a_22.mantissa._4_4_ = extraout_r1_01;
  a_22._8_8_ = 0x8000000000000000;
  __divxf3(a_22,b_22);
  local_58 = local_98;
  local_54 = local_94;
  local_50 = (ushort)local_90;
  local_40 = 0x401f;
  local_44 = 0x80000000;
  local_48 = 0;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_58 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_54 = local_34;
  local_50 = local_30;
  local_40 = 0xc01f;
  local_44 = 0x80000000;
  local_48 = 0;
  add_f80(x_,y_);
  uVar15 = local_30;
  uVar7 = local_34;
  uVar12 = local_38;
  a_24._12_4_ = local_34;
  a_24._8_4_ = local_38;
  a_23._12_4_ = local_34;
  a_23._8_4_ = local_38;
  a_23.mantissa._0_4_ = &local_88;
  uVar17 = (uint)local_30;
  b_23._8_4_ = uVar8;
  b_23.mantissa = (ulonglong)uVar17;
  b_23._12_4_ = uVar5;
  a_23.mantissa._4_4_ = extraout_r1_02;
  __mulxf3(a_23,b_23);
  local_48 = local_88;
  local_44 = local_84;
  local_40 = local_80;
  local_50 = 0x3fff;
  local_54 = 0x80000000;
  local_58 = 0;
  add_f80(x_,y_);
  uVar1 = local_30;
  uVar18 = local_34;
  uVar13 = local_38;
  a_24.mantissa._0_4_ = &local_78;
  b_24._8_4_ = uVar11;
  b_24.mantissa = (ulonglong)uVar17;
  b_24._12_4_ = uVar14;
  a_24.mantissa._4_4_ = extraout_r1_03;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  __mulxf3(a_24,b_24);
  local_44 = local_74;
  local_48 = local_78;
  local_40 = local_70;
  local_54 = uVar18;
  local_58 = uVar13;
  local_50 = uVar1;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_25.mantissa._0_4_ = &local_68;
  a_25._12_4_ = local_94;
  a_25._8_4_ = local_98;
  b_25.mantissa._4_4_ = local_8c;
  b_25.mantissa._0_4_ = local_90;
  b_25._8_4_ = local_38;
  b_25._12_4_ = local_34;
  a_25.mantissa._4_4_ = local_34;
  __mulxf3(a_25,b_25);
  local_44 = local_64;
  local_48 = local_68;
  local_40 = local_60;
  local_54 = uVar7;
  local_58 = uVar12;
  local_50 = uVar15;
  add_f80(x_,y_);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  *(uint *)odd = local_38;
  *(uint *)(odd + 4) = local_34;
  *(ushort *)(odd + 8) = local_30;
  return;
}

