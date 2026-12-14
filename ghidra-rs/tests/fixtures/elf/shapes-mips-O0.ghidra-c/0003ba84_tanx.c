
void tanx(f80 x_,f80 y_,i32 odd)

{
  undefined1 *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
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
  ushort uVar6;
  uint uVar7;
  ushort uVar8;
  short sVar9;
  uint extraout_at;
  uint uVar10;
  uint extraout_at_00;
  uint uVar11;
  uint extraout_at_01;
  ushort uVar12;
  uint uVar13;
  uint uVar14;
  uint *puVar15;
  uint extraout_v1;
  uint extraout_v1_00;
  undefined4 uVar16;
  undefined4 uVar17;
  uint *puVar18;
  uint *puVar19;
  int in_a3;
  uint uVar20;
  uint uVar21;
  ushort uVar22;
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
  undefined4 in_stack_fffffa50;
  undefined1 auVar23 [4];
  undefined4 in_stack_fffffa54;
  undefined2 in_stack_fffffa58;
  undefined2 uVar24;
  undefined2 uVar25;
  uint local_584;
  uint local_57c;
  undefined1 local_538 [4];
  undefined1 local_534 [2];
  undefined2 uStack_532;
  uint local_530;
  uint local_52c;
  ushort local_528;
  undefined1 auStack_526 [3];
  undefined1 auStack_523 [3];
  undefined4 local_520;
  undefined4 local_51c;
  undefined2 local_518;
  undefined1 auStack_516 [4];
  undefined2 local_512;
  uint local_510;
  undefined2 local_50c;
  undefined4 local_508;
  undefined4 local_504;
  undefined1 local_500 [4];
  undefined1 local_4fc [2];
  undefined2 uStack_4fa;
  undefined4 local_4f8;
  undefined4 local_4f4;
  undefined2 local_4f0;
  undefined1 auStack_4ee [3];
  undefined1 auStack_4eb [3];
  undefined4 local_4e8;
  undefined4 local_4e4;
  undefined2 local_4e0;
  undefined1 local_4de [4];
  undefined2 local_4da;
  uint local_4d8;
  undefined2 local_4d4;
  undefined4 local_4d0;
  undefined4 local_4cc;
  undefined2 local_4c8;
  undefined2 uStack_4c6;
  undefined2 uStack_4c4;
  undefined2 local_4c2;
  uint local_4c0;
  undefined4 local_4bc;
  undefined2 local_4b8;
  undefined4 local_4b0;
  undefined4 local_4ac;
  undefined1 local_4a8 [4];
  undefined1 local_4a4 [2];
  undefined2 uStack_4a2;
  uint local_4a0;
  uint local_49c;
  ushort local_498;
  undefined2 uStack_496;
  undefined4 local_494;
  uint local_490;
  undefined4 local_48c;
  undefined2 local_488;
  undefined4 local_480;
  undefined4 local_47c;
  undefined1 local_478 [4];
  undefined1 local_474 [2];
  undefined2 uStack_472;
  uint local_470;
  uint local_46c;
  ushort local_468;
  undefined2 uStack_466;
  undefined4 local_464;
  uint local_460;
  undefined4 local_45c;
  undefined2 local_458;
  undefined4 local_450;
  undefined4 local_44c;
  undefined1 local_448 [4];
  undefined1 local_444 [2];
  undefined2 uStack_442;
  uint local_440;
  uint local_43c;
  ushort local_438;
  undefined2 uStack_436;
  undefined4 local_434;
  uint local_430;
  undefined4 local_42c;
  undefined2 local_428;
  undefined4 local_420;
  undefined4 local_41c;
  undefined1 local_418 [4];
  undefined1 local_414 [2];
  undefined2 uStack_412;
  uint local_410;
  uint local_40c;
  ushort local_408;
  undefined2 uStack_406;
  undefined4 local_404;
  uint local_400;
  undefined4 local_3fc;
  undefined2 local_3f8;
  undefined4 local_3f0;
  undefined4 local_3ec;
  undefined1 local_3e8 [4];
  undefined1 local_3e4 [2];
  undefined2 uStack_3e2;
  uint local_3e0;
  uint local_3dc;
  ushort local_3d8;
  undefined2 uStack_3d6;
  undefined4 local_3d4;
  uint local_3d0;
  undefined4 local_3cc;
  undefined2 local_3c8;
  undefined4 local_3c0;
  undefined4 local_3bc;
  undefined1 local_3b8 [4];
  undefined1 local_3b4 [2];
  undefined2 uStack_3b2;
  uint local_3b0;
  uint local_3ac;
  ushort local_3a8;
  undefined2 uStack_3a6;
  undefined4 local_3a4;
  uint local_3a0;
  undefined4 local_39c;
  undefined2 local_398;
  uint local_390;
  undefined2 local_38c;
  undefined4 local_388;
  undefined4 local_384;
  undefined2 local_380;
  undefined2 uStack_37e;
  undefined2 uStack_37c;
  undefined2 local_37a;
  uint local_378;
  undefined4 local_374;
  undefined2 local_370;
  undefined4 local_368;
  undefined4 local_364;
  undefined1 local_360 [4];
  undefined1 local_35c [2];
  undefined2 uStack_35a;
  uint local_358;
  uint local_354;
  ushort local_350;
  undefined2 uStack_34e;
  undefined4 local_34c;
  uint local_348;
  undefined4 local_344;
  undefined2 local_340;
  undefined4 local_338;
  undefined4 local_334;
  undefined1 local_330 [4];
  undefined1 local_32c [2];
  undefined2 uStack_32a;
  uint local_328;
  uint local_324;
  ushort local_320;
  undefined2 uStack_31e;
  undefined4 local_31c;
  uint local_318;
  undefined4 local_314;
  undefined2 local_310;
  undefined4 local_308;
  undefined4 local_304;
  undefined1 local_300 [4];
  undefined1 local_2fc [2];
  undefined2 uStack_2fa;
  uint local_2f8;
  uint local_2f4;
  ushort local_2f0;
  undefined2 uStack_2ee;
  undefined4 local_2ec;
  uint local_2e8;
  undefined4 local_2e4;
  undefined2 local_2e0;
  undefined4 local_2d8;
  undefined4 local_2d4;
  undefined1 local_2d0 [4];
  undefined1 local_2cc [2];
  undefined2 uStack_2ca;
  uint local_2c8;
  uint local_2c4;
  ushort local_2c0;
  undefined2 uStack_2be;
  undefined4 local_2bc;
  uint local_2b8;
  undefined4 local_2b4;
  undefined2 local_2b0;
  undefined4 local_2a8;
  undefined4 local_2a4;
  undefined1 local_2a0 [4];
  undefined1 local_29c [2];
  undefined2 uStack_29a;
  uint local_298;
  uint local_294;
  ushort local_290;
  undefined2 uStack_28e;
  undefined4 local_28c;
  uint local_288;
  undefined4 local_284;
  undefined2 local_280;
  undefined4 local_278;
  undefined4 local_274;
  undefined1 local_270 [4];
  undefined1 local_26c [2];
  undefined2 uStack_26a;
  uint local_268;
  uint local_264;
  ushort local_260;
  undefined2 uStack_25e;
  undefined4 local_25c;
  uint local_258;
  undefined4 local_254;
  undefined2 local_250;
  undefined1 auStack_24e [4];
  undefined2 local_24a;
  undefined4 local_248;
  undefined4 local_244;
  undefined1 local_240 [4];
  undefined1 local_23c [2];
  undefined2 uStack_23a;
  uint local_238;
  uint local_234;
  ushort local_230;
  undefined1 auStack_22e [3];
  undefined1 auStack_22b [3];
  undefined4 local_228;
  undefined4 local_224;
  undefined2 local_220;
  undefined1 auStack_21e [4];
  undefined2 local_21a;
  undefined4 local_218;
  undefined4 local_214;
  undefined2 local_210;
  undefined2 uStack_20e;
  undefined2 uStack_20c;
  undefined2 local_20a;
  uint local_208;
  uint local_204;
  ushort local_200;
  undefined2 uStack_1fe;
  undefined4 local_1fc;
  uint local_1f8;
  undefined4 local_1f4;
  undefined2 local_1f0;
  undefined4 local_1e8;
  undefined4 local_1e4;
  undefined1 local_1e0 [4];
  undefined1 local_1dc [2];
  undefined2 uStack_1da;
  uint local_1d8;
  uint local_1d4;
  ushort local_1d0;
  undefined2 uStack_1ce;
  undefined4 local_1cc;
  uint local_1c8;
  undefined4 local_1c4;
  undefined2 local_1c0;
  undefined4 local_1b8;
  undefined4 local_1b4;
  undefined2 local_1b0;
  undefined2 uStack_1ae;
  undefined2 uStack_1ac;
  undefined2 uStack_1aa;
  uint local_1a8;
  undefined4 local_1a4;
  undefined2 local_1a0;
  uint local_198;
  uint local_194;
  undefined1 local_190 [4];
  undefined1 local_18c [2];
  undefined2 uStack_18a;
  uint local_188;
  uint local_184;
  ushort local_180;
  undefined1 auStack_17e [3];
  undefined1 auStack_17b [3];
  undefined8 local_178;
  undefined4 local_170;
  undefined4 local_16c;
  uint local_168;
  uint local_164;
  ushort local_160;
  undefined2 uStack_15e;
  undefined4 local_15c;
  uint local_158;
  undefined4 local_154;
  ushort local_150;
  uint local_148;
  uint local_144;
  ushort local_140;
  undefined2 uStack_13e;
  uint local_138;
  undefined4 local_134;
  ushort local_130;
  uint local_128;
  uint local_124;
  ushort local_120;
  uint local_118;
  uint local_114;
  ushort local_110;
  undefined1 auStack_10e [4];
  undefined2 local_10a;
  uint local_108;
  uint local_104;
  ushort local_100;
  undefined2 uStack_fe;
  undefined2 uStack_fc;
  undefined2 uStack_fa;
  uint local_f8;
  undefined4 local_f4;
  undefined2 local_f0;
  undefined1 auStack_ee [4];
  undefined2 local_ea;
  uint local_e8;
  uint local_e4;
  undefined4 local_e0;
  undefined4 local_dc;
  uint local_d8;
  uint local_d4;
  ushort local_d0;
  undefined1 auStack_ce [3];
  undefined1 auStack_cb [3];
  uint local_c8;
  undefined4 local_c4;
  undefined2 local_c0;
  uint local_b8;
  uint local_b4;
  undefined4 local_b0;
  undefined4 local_ac;
  uint local_a8;
  uint local_a4;
  ushort local_a0;
  undefined2 uStack_9e;
  undefined2 uStack_9c;
  undefined2 uStack_9a;
  uint local_98;
  undefined4 local_94;
  undefined2 local_90;
  uint local_88;
  undefined4 local_84;
  undefined2 uStack_7e;
  undefined2 uStack_7c;
  undefined2 local_7a;
  uint local_78;
  uint local_74;
  ushort local_70;
  undefined2 uStack_6e;
  undefined4 local_6c;
  uint local_68;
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
  
                    /* Unresolved local var: f80 x@[???]
                       Unresolved local var: f80 y@[???]
                       Unresolved local var: f64 T9@[???]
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
                       Unresolved local var: i8 sign@[???]
                       Unresolved local var: bool big@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: f80 w@[???]
                       Unresolved local var: f80 r@[???]
                       Unresolved local var: f80 v@[???]
                       Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: f80 t@[???] */
  puVar15 = (uint *)CONCAT22((short)((uint)register0x00000018 >> 0x10),
                             (short)((unkuint10)x_ >> 0x40));
  puVar19 = (uint *)((unkuint10)x_ >> 0x20);
  puVar18 = SUB104(x_,0);
  uVar25 = *(undefined2 *)((int)puVar19 + 0xe);
  uVar22 = (ushort)puVar19[2];
  uVar20 = puVar19[1];
  uVar21 = *puVar19;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  uVar13 = *(uint *)((int)puVar19 + 10);
  uVar12 = uVar22 & 0x7fff;
  local_584 = puVar15[1];
  local_57c = *puVar15;
  uVar6 = (ushort)puVar15[2];
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if ((uVar12 == 0x7fff) && (uVar21 != 0 || uVar20 != 0x80000000)) {
    bVar2 = false;
    bVar5 = false;
  }
  else {
    if ((uVar21 != 0x6277c45d || (uVar20 ^ 0xaca18bd6) != 0) || (uVar12 != 0x3ffe)) {
                    /* Unresolved local var: u80 b_fraction@[???] */
      bVar2 = 0xaca18bd6 < uVar20;
      if ((uVar20 ^ 0xaca18bd6) == 0) {
        bVar2 = 0x6277c45c < uVar21;
      }
      bVar5 = 0x3ffe < uVar12;
      if (uVar12 == 0x3ffe) {
        bVar5 = bVar2;
      }
      if (!bVar5) {
        bVar2 = false;
        bVar5 = false;
        goto LAB_0003bd20;
      }
    }
    if (((uVar21 == 0 && (uVar22 & 0x7fff) == 0) && uVar20 == 0) ||
       ((uVar21 == 0 && uVar20 == 0 && (uVar22 == 0)))) {
      bVar2 = false;
      local_40 = uVar22 ^ 0x8000;
    }
    else {
      bVar2 = (short)uVar22 < 0;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = uVar22 ^ 0x8000;
      if (bVar2) {
        local_40 = uVar22;
      }
    }
    local_50 = 0x3ffe;
    local_54 = 0xc90fdaa2;
    local_58 = 0x2168c235;
    local_48 = uVar21;
    local_44 = uVar20;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(in_stack_fffffa58,CONCAT44(in_stack_fffffa54,in_stack_fffffa50)));
    uVar22 = local_30;
    uVar21 = local_34;
    uVar20 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = uVar6 ^ 0x8000;
    if (bVar2) {
      local_40 = uVar6;
    }
    local_54 = 0xece675d1;
    local_58 = 0xfc8f8cbb;
    local_50 = 0xbfbc;
    local_48 = local_57c;
    local_44 = local_584;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(in_stack_fffffa58,CONCAT44(in_stack_fffffa54,in_stack_fffffa50)));
    local_54 = uVar21;
    local_58 = uVar20;
    local_50 = uVar22;
    local_44 = local_34;
    local_48 = local_38;
    local_40 = local_30;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(in_stack_fffffa58,CONCAT44(in_stack_fffffa54,in_stack_fffffa50)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_57c = 0;
    bVar5 = true;
    local_584 = 0;
    uVar6 = 0;
    uVar20 = local_34;
    uVar21 = local_38;
    uVar22 = local_30;
  }
LAB_0003bd20:
  puVar1 = local_534 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | uVar13 >> (3 - uVar11) * 8;
  uVar11 = (uint)auStack_523 & 3;
  puVar19 = (uint *)(auStack_523 + -uVar11);
  *puVar19 = *puVar19 & -1 << (uVar11 + 1) * 8 | uVar13 >> (3 - uVar11) * 8;
  local_530 = uVar21;
  local_538._0_2_ = uVar22;
  _local_534 = CONCAT22(uVar25,local_534);
  _local_528 = CONCAT22(auStack_526._0_2_,uVar22);
  stack0xfffffadc = CONCAT22(uVar25,stack0xfffffadc);
  local_52c = uVar20;
  puVar1 = local_538 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | uVar13 << uVar11 * 8;
  uVar11 = (uint)auStack_526 & 3;
  puVar19 = (uint *)(auStack_526 + -uVar11);
  *puVar19 = *puVar19 & 0xffffffffU >> (4 - uVar11) * 8 | uVar13 << uVar11 * 8;
  a.mantissa._0_4_ = &local_520;
  a._12_4_ = uVar20;
  a._8_4_ = uVar21;
  b.mantissa._4_4_ = _local_534;
  b.mantissa._0_4_ = local_538;
  b.exponent = (short)local_530;
  b._10_2_ = (short)(local_530 >> 0x10);
  b._12_4_ = local_52c;
  a.mantissa._4_4_ = stack0xfffffadc;
  __mulxf3(a,b);
  uVar11 = (uint)(auStack_516 + 3) & 3;
  a_00.mantissa._0_4_ = &local_4e8;
  uVar3 = (uint)auStack_516 & 3;
  uVar10 = (*(int *)(auStack_516 + 3 + -uVar11) << (3 - uVar11) * 8 |
           extraout_at & 0xffffffffU >> (uVar11 + 1) * 8) & -1 << (4 - uVar3) * 8 |
           *(uint *)(auStack_516 + -uVar3) >> uVar3 * 8;
  puVar1 = local_4fc + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | uVar10 >> (3 - uVar11) * 8;
  uVar11 = (uint)auStack_4eb & 3;
  puVar19 = (uint *)(auStack_4eb + -uVar11);
  *puVar19 = *puVar19 & -1 << (uVar11 + 1) * 8 | uVar10 >> (3 - uVar11) * 8;
  local_504 = local_51c;
  local_508 = local_520;
  local_4f4 = local_51c;
  local_4f8 = local_520;
  _local_4fc = CONCAT22(local_512,local_4fc);
  stack0xfffffb14 = CONCAT22(local_512,stack0xfffffb14);
  local_500._0_2_ = local_518;
  _local_4f0 = CONCAT22(auStack_4ee._0_2_,local_518);
  puVar1 = local_500 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | uVar10 << uVar11 * 8;
  uVar11 = (uint)auStack_4ee & 3;
  puVar19 = (uint *)(auStack_4ee + -uVar11);
  *puVar19 = *puVar19 & 0xffffffffU >> (4 - uVar11) * 8 | uVar10 << uVar11 * 8;
  a_00._12_4_ = local_51c;
  a_00._8_4_ = local_520;
  b_00.mantissa._4_4_ = _local_4fc;
  b_00.mantissa._0_4_ = local_500;
  b_00.exponent = (short)local_4f8;
  b_00._10_2_ = (short)((uint)local_4f8 >> 0x10);
  b_00._12_4_ = local_4f4;
  a_00.mantissa._4_4_ = stack0xfffffb14;
  __mulxf3(a_00,b_00);
  uVar11 = (uint)(local_4de + 3) & 3;
  a_01.mantissa._0_4_ = &local_4c0;
  uVar3 = (uint)local_4de & 3;
  local_510 = (*(int *)(local_4de + 3 + -uVar11) << (3 - uVar11) * 8 |
              extraout_v1 & 0xffffffffU >> (uVar11 + 1) * 8) & -1 << (4 - uVar3) * 8 |
              *(uint *)(local_4de + -uVar3) >> uVar3 * 8;
  local_50c = local_4da;
  local_4d4 = local_4da;
  _local_3e4 = CONCAT22(local_4da,local_3e4);
  _local_414 = CONCAT22(local_4da,local_414);
  _local_444 = CONCAT22(local_4da,local_444);
  _local_474 = CONCAT22(local_4da,local_474);
  _local_4a4 = CONCAT22(local_4da,local_4a4);
  puVar1 = local_3e4 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  puVar1 = local_414 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  puVar1 = local_444 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  puVar1 = local_474 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  puVar1 = local_4a4 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  local_4d8 = local_510;
  puVar1 = local_3e8 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  puVar1 = local_418 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  puVar1 = local_448 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  puVar1 = local_478 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  puVar1 = local_4a8 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  local_4c8 = local_4e0;
  local_4d0 = local_4e8;
  local_4cc = local_4e4;
  local_4c2 = local_4da;
  uStack_4c6 = local_4de._0_2_;
  uStack_4c4 = local_4de._2_2_;
  uVar24 = 0xf800;
  uVar17 = CONCAT22(local_4da,uStack_4c4);
  uVar16 = CONCAT22(uStack_4c6,local_4e0);
  a_01._12_4_ = local_4e4;
  a_01._8_4_ = local_4e8;
  b_01.mantissa._4_4_ = uVar17;
  b_01.mantissa._0_4_ = uVar16;
  b_01.exponent = 0xf800;
  b_01._10_2_ = 0x643;
  b_01._12_4_ = 0x9c1aa1b6;
  a_01.mantissa._4_4_ = 0x3fec;
  __mulxf3(a_01,b_01);
  local_44 = local_4bc;
  local_48 = local_4c0;
  local_40 = local_4b8;
  local_54 = 0x835ac8a0;
  local_58 = 0xd3659800;
  local_50 = 0x3fee;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar17,uVar16)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_4ac = local_4e4;
  local_4b0 = local_4e8;
  local_4a8._0_2_ = local_4e0;
  a_02.mantissa._0_4_ = &local_490;
  local_4a0 = local_38;
  local_49c = local_34;
  _local_498 = CONCAT22(uStack_496,local_30);
  uVar24 = (undefined2)local_38;
  a_02._12_4_ = local_4e4;
  a_02._8_4_ = local_4e8;
  b_02.mantissa._4_4_ = _local_4a4;
  b_02.mantissa._0_4_ = local_4a8;
  b_02.exponent = uVar24;
  b_02._10_2_ = (short)(local_38 >> 0x10);
  b_02._12_4_ = local_34;
  a_02.mantissa._4_4_ = local_494;
  auVar23 = local_4a8;
  __mulxf3(a_02,b_02);
  local_44 = local_48c;
  local_48 = local_490;
  local_40 = local_488;
  local_54 = 0x97af2b1f;
  local_58 = 0x2a43f000;
  local_50 = 0x3fef;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(_local_4a4,auVar23)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_47c = local_4e4;
  local_480 = local_4e8;
  local_478._0_2_ = local_4e0;
  a_03.mantissa._0_4_ = &local_460;
  local_470 = local_38;
  local_46c = local_34;
  _local_468 = CONCAT22(uStack_466,local_30);
  uVar24 = (undefined2)local_38;
  a_03._12_4_ = local_4e4;
  a_03._8_4_ = local_4e8;
  b_03.mantissa._4_4_ = _local_474;
  b_03.mantissa._0_4_ = local_478;
  b_03.exponent = uVar24;
  b_03._10_2_ = (short)(local_38 >> 0x10);
  b_03._12_4_ = local_34;
  a_03.mantissa._4_4_ = local_464;
  auVar23 = local_478;
  __mulxf3(a_03,b_03);
  local_44 = local_45c;
  local_48 = local_460;
  local_40 = local_458;
  local_54 = 0xcbbf7e13;
  local_58 = 0x4037a000;
  local_50 = 0x3ff1;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(_local_474,auVar23)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_44c = local_4e4;
  local_450 = local_4e8;
  local_448._0_2_ = local_4e0;
  a_04.mantissa._0_4_ = &local_430;
  local_440 = local_38;
  local_43c = local_34;
  _local_438 = CONCAT22(uStack_436,local_30);
  uVar24 = (undefined2)local_38;
  a_04._12_4_ = local_4e4;
  a_04._8_4_ = local_4e8;
  b_04.mantissa._4_4_ = _local_444;
  b_04.mantissa._0_4_ = local_448;
  b_04.exponent = uVar24;
  b_04._10_2_ = (short)(local_38 >> 0x10);
  b_04._12_4_ = local_34;
  a_04.mantissa._4_4_ = local_434;
  auVar23 = local_448;
  __mulxf3(a_04,b_04);
  local_44 = local_42c;
  local_48 = local_430;
  local_40 = local_428;
  local_54 = 0x9aac9ac3;
  local_58 = 0x42dc1800;
  local_50 = 0x3ff4;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(_local_444,auVar23)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_41c = local_4e4;
  local_420 = local_4e8;
  local_418._0_2_ = local_4e0;
  a_05.mantissa._0_4_ = &local_400;
  local_410 = local_38;
  local_40c = local_34;
  _local_408 = CONCAT22(uStack_406,local_30);
  uVar24 = (undefined2)local_38;
  a_05._12_4_ = local_4e4;
  a_05._8_4_ = local_4e8;
  b_05.mantissa._4_4_ = _local_414;
  b_05.mantissa._0_4_ = local_418;
  b_05.exponent = uVar24;
  b_05._10_2_ = (short)(local_38 >> 0x10);
  b_05._12_4_ = local_34;
  a_05.mantissa._4_4_ = local_404;
  auVar23 = local_418;
  __mulxf3(a_05,b_05);
  local_44 = local_3fc;
  local_48 = local_400;
  local_40 = local_3f8;
  local_54 = 0xeb69e8c2;
  local_58 = 0xebffc000;
  local_50 = 0x3ff6;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(_local_414,auVar23)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_3ec = local_4e4;
  local_3f0 = local_4e8;
  local_3e8._0_2_ = local_4e0;
  a_06.mantissa._0_4_ = &local_3d0;
  local_3e0 = local_38;
  local_3dc = local_34;
  _local_3d8 = CONCAT22(uStack_3d6,local_30);
  uVar24 = (undefined2)local_38;
  a_06._12_4_ = local_4e4;
  a_06._8_4_ = local_4e8;
  b_06.mantissa._4_4_ = _local_3e4;
  b_06.mantissa._0_4_ = local_3e8;
  b_06.exponent = uVar24;
  b_06._10_2_ = (short)(local_38 >> 0x10);
  b_06._12_4_ = local_34;
  a_06.mantissa._4_4_ = local_3d4;
  auVar23 = local_3e8;
  __mulxf3(a_06,b_06);
  local_44 = local_3cc;
  local_48 = local_3d0;
  local_40 = local_3c8;
  local_54 = 0xb327a441;
  local_58 = 0x660e1000;
  local_50 = 0x3ff9;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(_local_3e4,auVar23)));
  uVar14 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_07.mantissa._0_4_ = &local_3a0;
  puVar1 = local_3b4 + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_4d8 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_3bc = local_4e4;
  local_3c0 = local_4e8;
  local_3b8._0_2_ = local_4e0;
  _local_3b4 = CONCAT22(local_4d4,local_3b4);
  local_3ac = uVar14;
  local_3b0 = uVar3;
  puVar1 = local_3b8 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_4d8 << uVar11 * 8;
  _local_3a8 = CONCAT22(uStack_3a6,uVar12);
  uVar24 = (undefined2)local_3b0;
  a_07._12_4_ = local_4e4;
  a_07._8_4_ = local_4e8;
  b_07.mantissa._4_4_ = _local_3b4;
  b_07.mantissa._0_4_ = local_3b8;
  b_07.exponent = uVar24;
  b_07._10_2_ = (short)(local_3b0 >> 0x10);
  b_07._12_4_ = local_3ac;
  a_07.mantissa._4_4_ = local_3a4;
  auVar23 = local_3b8;
  uVar16 = _local_3b4;
  __mulxf3(a_07,b_07);
  local_44 = local_39c;
  local_48 = local_3a0;
  local_40 = local_398;
  local_54 = 0x88888888;
  local_58 = 0x888893c3;
  local_50 = 0x3ffc;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar16,auVar23)));
  uVar4 = local_34;
  uVar14 = local_38;
  a_08.mantissa._0_4_ = &local_378;
  local_384 = local_4e4;
  local_388 = local_4e8;
  local_380 = local_4e0;
  uStack_37e = (undefined2)local_510;
  uStack_37c = (undefined2)(local_510 >> 0x10);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_37a = local_50c;
  uVar24 = 0xc800;
  uVar17 = CONCAT22(local_50c,uStack_37c);
  uVar16 = CONCAT22(uStack_37e,local_4e0);
  a_08._12_4_ = local_4e4;
  a_08._8_4_ = local_4e8;
  b_08.mantissa._4_4_ = uVar17;
  b_08.mantissa._0_4_ = uVar16;
  b_08.exponent = 0xc800;
  b_08._10_2_ = 0xd25a;
  b_08._12_4_ = 0xdad5f79d;
  a_08.mantissa._4_4_ = 0xbfec;
  __mulxf3(a_08,b_08);
  local_44 = local_374;
  local_48 = local_378;
  local_40 = local_370;
  local_54 = 0xa2606c06;
  local_58 = 0x6344b000;
  local_50 = 0x3fec;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar17,uVar16)));
  uVar7 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_09.mantissa._0_4_ = &local_348;
  puVar1 = local_35c + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_364 = local_4e4;
  local_368 = local_4e8;
  local_360._0_2_ = local_4e0;
  _local_35c = CONCAT22(local_50c,local_35c);
  local_354 = uVar7;
  local_358 = uVar3;
  puVar1 = local_360 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  _local_350 = CONCAT22(uStack_34e,uVar12);
  uVar24 = (undefined2)local_358;
  a_09._12_4_ = local_4e4;
  a_09._8_4_ = local_4e8;
  b_09.mantissa._4_4_ = _local_35c;
  b_09.mantissa._0_4_ = local_360;
  b_09.exponent = uVar24;
  b_09._10_2_ = (short)(local_358 >> 0x10);
  b_09._12_4_ = local_354;
  a_09.mantissa._4_4_ = local_34c;
  auVar23 = local_360;
  uVar16 = _local_35c;
  __mulxf3(a_09,b_09);
  local_44 = local_344;
  local_48 = local_348;
  local_40 = local_340;
  local_54 = 0xa13ad04d;
  local_58 = 0x9e756000;
  local_50 = 0x3ff0;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar16,auVar23)));
  uVar7 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_10.mantissa._0_4_ = &local_318;
  puVar1 = local_32c + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_334 = local_4e4;
  local_338 = local_4e8;
  local_330._0_2_ = local_4e0;
  _local_32c = CONCAT22(local_50c,local_32c);
  local_324 = uVar7;
  local_328 = uVar3;
  puVar1 = local_330 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  _local_320 = CONCAT22(uStack_31e,uVar12);
  uVar24 = (undefined2)local_328;
  a_10._12_4_ = local_4e4;
  a_10._8_4_ = local_4e8;
  b_10.mantissa._4_4_ = _local_32c;
  b_10.mantissa._0_4_ = local_330;
  b_10.exponent = uVar24;
  b_10._10_2_ = (short)(local_328 >> 0x10);
  b_10._12_4_ = local_324;
  a_10.mantissa._4_4_ = local_31c;
  auVar23 = local_330;
  uVar16 = _local_32c;
  __mulxf3(a_10,b_10);
  local_44 = local_314;
  local_48 = local_318;
  local_40 = local_310;
  local_54 = 0xfab12101;
  local_58 = 0x35adf000;
  local_50 = 0x3ff2;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar16,auVar23)));
  uVar7 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_11.mantissa._0_4_ = &local_2e8;
  puVar1 = local_2fc + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_304 = local_4e4;
  local_308 = local_4e8;
  local_300._0_2_ = local_4e0;
  _local_2fc = CONCAT22(local_50c,local_2fc);
  local_2f4 = uVar7;
  local_2f8 = uVar3;
  puVar1 = local_300 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  _local_2f0 = CONCAT22(uStack_2ee,uVar12);
  uVar24 = (undefined2)local_2f8;
  a_11._12_4_ = local_4e4;
  a_11._8_4_ = local_4e8;
  b_11.mantissa._4_4_ = _local_2fc;
  b_11.mantissa._0_4_ = local_300;
  b_11.exponent = uVar24;
  b_11._10_2_ = (short)(local_2f8 >> 0x10);
  b_11._12_4_ = local_2f4;
  a_11.mantissa._4_4_ = local_2ec;
  auVar23 = local_300;
  uVar16 = _local_2fc;
  __mulxf3(a_11,b_11);
  local_44 = local_2e4;
  local_48 = local_2e8;
  local_40 = local_2e0;
  local_54 = 0xbed1aa55;
  local_58 = 0x1fcb5800;
  local_50 = 0x3ff5;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar16,auVar23)));
  uVar7 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_12.mantissa._0_4_ = &local_2b8;
  puVar1 = local_2cc + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_2d4 = local_4e4;
  local_2d8 = local_4e8;
  local_2d0._0_2_ = local_4e0;
  _local_2cc = CONCAT22(local_50c,local_2cc);
  local_2c4 = uVar7;
  local_2c8 = uVar3;
  puVar1 = local_2d0 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  _local_2c0 = CONCAT22(uStack_2be,uVar12);
  uVar24 = (undefined2)local_2c8;
  a_12._12_4_ = local_4e4;
  a_12._8_4_ = local_4e8;
  b_12.mantissa._4_4_ = _local_2cc;
  b_12.mantissa._0_4_ = local_2d0;
  b_12.exponent = uVar24;
  b_12._10_2_ = (short)(local_2c8 >> 0x10);
  b_12._12_4_ = local_2c4;
  a_12.mantissa._4_4_ = local_2bc;
  auVar23 = local_2d0;
  uVar16 = _local_2cc;
  __mulxf3(a_12,b_12);
  local_44 = local_2b4;
  local_48 = local_2b8;
  local_40 = local_2b0;
  local_54 = 0x91371aae;
  local_58 = 0xbb09000;
  local_50 = 0x3ff8;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar16,auVar23)));
  uVar7 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_13.mantissa._0_4_ = &local_288;
  puVar1 = local_29c + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | local_510 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_2a4 = local_4e4;
  local_2a8 = local_4e8;
  local_2a0._0_2_ = local_4e0;
  _local_29c = CONCAT22(local_50c,local_29c);
  local_294 = uVar7;
  local_298 = uVar3;
  puVar1 = local_2a0 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | local_510 << uVar11 * 8;
  _local_290 = CONCAT22(uStack_28e,uVar12);
  uVar24 = (undefined2)local_298;
  a_13._12_4_ = local_4e4;
  a_13._8_4_ = local_4e8;
  b_13.mantissa._4_4_ = _local_29c;
  b_13.mantissa._0_4_ = local_2a0;
  b_13.exponent = uVar24;
  b_13._10_2_ = (short)(local_298 >> 0x10);
  b_13._12_4_ = local_294;
  a_13.mantissa._4_4_ = local_28c;
  auVar23 = local_2a0;
  uVar16 = _local_29c;
  __mulxf3(a_13,b_13);
  local_44 = local_284;
  local_48 = local_288;
  local_40 = local_280;
  local_54 = 0xdd0dd0dd;
  local_58 = 0xdc13ba2;
  local_50 = 0x3ffa;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar24,CONCAT44(uVar16,auVar23)));
  uVar7 = local_34;
  uVar3 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_14.mantissa._0_4_ = &local_258;
  puVar1 = local_26c + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | uVar10 >> (3 - uVar11) * 8;
  uVar12 = local_30;
  local_274 = local_51c;
  local_278 = local_520;
  local_270._0_2_ = local_518;
  _local_26c = CONCAT22(local_512,local_26c);
  local_264 = uVar7;
  local_268 = uVar3;
  puVar1 = local_270 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | uVar10 << uVar11 * 8;
  _local_260 = CONCAT22(uStack_25e,uVar12);
  a_14._12_4_ = local_51c;
  a_14._8_4_ = local_520;
  b_14.mantissa._4_4_ = _local_26c;
  b_14.mantissa._0_4_ = local_270;
  b_14.exponent = (short)local_268;
  b_14._10_2_ = (short)(local_268 >> 0x10);
  b_14._12_4_ = local_264;
  a_14.mantissa._4_4_ = local_25c;
  __mulxf3(a_14,b_14);
  uVar11 = (uint)(auStack_24e + 3) & 3;
  a_15.mantissa._0_4_ = &local_228;
  uVar3 = (uint)auStack_24e & 3;
  local_390 = (*(int *)(auStack_24e + 3 + -uVar11) << (3 - uVar11) * 8 |
              extraout_v1_00 & 0xffffffffU >> (uVar11 + 1) * 8) & -1 << (4 - uVar3) * 8 |
              *(uint *)(auStack_24e + -uVar3) >> uVar3 * 8;
  puVar1 = local_23c + 1;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & -1 << (uVar11 + 1) * 8 | uVar10 >> (3 - uVar11) * 8;
  uVar11 = (uint)auStack_22b & 3;
  puVar19 = (uint *)(auStack_22b + -uVar11);
  *puVar19 = *puVar19 & -1 << (uVar11 + 1) * 8 | uVar13 >> (3 - uVar11) * 8;
  local_248 = local_520;
  local_244 = local_51c;
  local_240._0_2_ = local_518;
  local_238 = uVar21;
  local_234 = uVar20;
  _local_230 = CONCAT22(auStack_22e._0_2_,uVar22);
  local_38c = local_24a;
  _local_23c = CONCAT22(local_512,local_23c);
  stack0xfffffdd4 = CONCAT22(uVar25,stack0xfffffdd4);
  puVar1 = local_240 + 2;
  uVar11 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar11) =
       *(uint *)(puVar1 + -uVar11) & 0xffffffffU >> (4 - uVar11) * 8 | uVar10 << uVar11 * 8;
  uVar11 = (uint)auStack_22e & 3;
  puVar19 = (uint *)(auStack_22e + -uVar11);
  *puVar19 = *puVar19 & 0xffffffffU >> (4 - uVar11) * 8 | uVar13 << uVar11 * 8;
  uVar25 = (undefined2)local_238;
  a_15._12_4_ = local_51c;
  a_15._8_4_ = local_520;
  b_15.mantissa._4_4_ = _local_23c;
  b_15.mantissa._0_4_ = local_240;
  b_15.exponent = uVar25;
  b_15._10_2_ = (short)(local_238 >> 0x10);
  b_15._12_4_ = local_234;
  a_15.mantissa._4_4_ = stack0xfffffdd4;
  auVar23 = local_240;
  __mulxf3(a_15,b_15);
  uVar13 = (uint)(auStack_21e + 3) & 3;
  local_44 = local_254;
  local_48 = local_258;
  local_40 = local_250;
  uVar11 = (uint)auStack_21e & 3;
  uVar13 = (*(int *)(auStack_21e + 3 + -uVar13) << (3 - uVar13) * 8 |
           extraout_at_00 & 0xffffffffU >> (uVar13 + 1) * 8) & -1 << (4 - uVar11) * 8 |
           *(uint *)(auStack_21e + -uVar11) >> uVar11 * 8;
  uStack_1aa = local_21a;
  local_20a = local_21a;
  uStack_1ae = (undefined2)uVar13;
  uStack_1ac = (undefined2)(uVar13 >> 0x10);
  local_54 = uVar4;
  local_58 = uVar14;
  uStack_20e = uStack_1ae;
  uStack_20c = uStack_1ac;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(_local_23c,auVar23)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_214 = local_224;
  local_218 = local_228;
  local_210 = local_220;
  a_16.mantissa._0_4_ = &local_1f8;
  local_208 = local_38;
  local_204 = local_34;
  _local_200 = CONCAT22(uStack_1fe,local_30);
  uVar25 = (undefined2)local_38;
  uVar17 = CONCAT22(local_20a,uStack_20c);
  uVar16 = CONCAT22(uStack_20e,local_220);
  a_16._12_4_ = local_224;
  a_16._8_4_ = local_228;
  b_16.mantissa._4_4_ = uVar17;
  b_16.mantissa._0_4_ = uVar16;
  b_16.exponent = uVar25;
  b_16._10_2_ = (short)(local_38 >> 0x10);
  b_16._12_4_ = local_34;
  a_16.mantissa._4_4_ = local_1fc;
  __mulxf3(a_16,b_16);
  local_44 = local_584;
  local_48 = local_57c;
  local_54 = local_1f4;
  local_58 = local_1f8;
  local_50 = local_1f0;
  local_40 = uVar6;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(uVar17,uVar16)));
  uVar3 = local_34;
  uVar11 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_17.mantissa._0_4_ = &local_1c8;
  puVar1 = local_1dc + 1;
  uVar13 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar13) =
       *(uint *)(puVar1 + -uVar13) & -1 << (uVar13 + 1) * 8 | uVar10 >> (3 - uVar13) * 8;
  uVar12 = local_30;
  local_1e4 = local_51c;
  local_1d4 = uVar3;
  local_1d8 = uVar11;
  local_1e8 = local_520;
  local_1e0._0_2_ = local_518;
  _local_1dc = CONCAT22(local_512,local_1dc);
  puVar1 = local_1e0 + 2;
  uVar13 = (uint)puVar1 & 3;
  *(uint *)(puVar1 + -uVar13) =
       *(uint *)(puVar1 + -uVar13) & 0xffffffffU >> (4 - uVar13) * 8 | uVar10 << uVar13 * 8;
  _local_1d0 = CONCAT22(uStack_1ce,uVar12);
  uVar25 = (undefined2)local_1d8;
  a_17._12_4_ = local_51c;
  a_17._8_4_ = local_520;
  b_17.mantissa._4_4_ = _local_1dc;
  b_17.mantissa._0_4_ = local_1e0;
  b_17.exponent = uVar25;
  b_17._10_2_ = (short)(local_1d8 >> 0x10);
  b_17._12_4_ = local_1d4;
  a_17.mantissa._4_4_ = local_1cc;
  auVar23 = local_1e0;
  __mulxf3(a_17,b_17);
  local_54 = local_584;
  local_58 = local_57c;
  local_44 = local_1c4;
  local_48 = local_1c8;
  local_40 = local_1c0;
  local_50 = uVar6;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(_local_1dc,auVar23)));
  uVar6 = local_30;
  uVar11 = local_34;
  uVar13 = local_38;
  local_1b4 = local_224;
  local_1b8 = local_228;
  local_1b0 = local_220;
  uVar25 = (undefined2)local_228;
  uVar16 = 0;
  uVar17 = 0x3ffd;
  a_18.mantissa._0_4_ = &local_1a8;
  b_18.exponent = uVar25;
  b_18.mantissa = 0x3ffd;
  b_18._10_2_ = (short)((uint)local_228 >> 0x10);
  b_18._12_4_ = local_224;
  a_18.mantissa._4_4_ = local_224;
  a_18._8_8_ = 0xaaaaaaaaaaaaaaa5;
  __mulxf3(a_18,b_18);
  local_54 = uVar11;
  local_58 = uVar13;
  local_50 = uVar6;
  local_44 = local_1a4;
  local_48 = local_1a8;
  local_40 = local_1a0;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
  uVar6 = local_30;
  uVar3 = local_34;
  uVar13 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_44 = local_34;
  local_48 = local_38;
  local_40 = local_30;
  local_58 = uVar21;
  local_54 = uVar20;
  local_50 = uVar22;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
  uVar12 = local_30;
  uVar14 = local_34;
  uVar11 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if (bVar5) {
    puVar1 = local_18c + 1;
    uVar4 = (uint)puVar1 & 3;
    *(uint *)(puVar1 + -uVar4) =
         *(uint *)(puVar1 + -uVar4) & -1 << (uVar4 + 1) * 8 | local_510 >> (3 - uVar4) * 8;
    uVar4 = (uint)auStack_17b & 3;
    puVar19 = (uint *)(auStack_17b + -uVar4);
    *puVar19 = *puVar19 & -1 << (uVar4 + 1) * 8 | local_510 >> (3 - uVar4) * 8;
    local_198 = uVar11;
    local_188 = uVar11;
    _local_18c = CONCAT22(local_50c,local_18c);
    stack0xfffffe84 = CONCAT22(local_50c,stack0xfffffe84);
    local_190._0_2_ = uVar12;
    _local_180 = CONCAT22(auStack_17e._0_2_,uVar12);
    local_194 = uVar14;
    local_184 = uVar14;
    puVar1 = local_190 + 2;
    uVar4 = (uint)puVar1 & 3;
    *(uint *)(puVar1 + -uVar4) =
         *(uint *)(puVar1 + -uVar4) & 0xffffffffU >> (4 - uVar4) * 8 | local_510 << uVar4 * 8;
    uVar4 = (uint)auStack_17e & 3;
    puVar19 = (uint *)(auStack_17e + -uVar4);
    *puVar19 = *puVar19 & 0xffffffffU >> (4 - uVar4) * 8 | local_510 << uVar4 * 8;
    uVar25 = (undefined2)local_188;
    a_19.mantissa._0_4_ = &local_178;
    a_19._12_4_ = uVar14;
    a_19._8_4_ = uVar11;
    b_19.mantissa._4_4_ = _local_18c;
    b_19.mantissa._0_4_ = local_190;
    b_19.exponent = uVar25;
    b_19._10_2_ = (short)(local_188 >> 0x10);
    b_19._12_4_ = local_184;
    a_19.mantissa._4_4_ = stack0xfffffe84;
    auVar23 = local_190;
    uVar16 = _local_18c;
    __mulxf3(a_19,b_19);
    local_54 = uVar14;
    local_58 = uVar11;
    local_50 = uVar12;
    uVar11 = in_a3 * -2 + 1;
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
    uVar14 = (int)uVar11 >> 0x1f;
    sVar9 = -0x4001;
    if (in_a3 == 0) {
      sVar9 = 0x3fff;
    }
                    /* Unresolved local var: u7 shift_amt@[???] */
    sVar9 = sVar9 + (short)((uVar11 ^ uVar14) - uVar14 >> 1);
    local_44 = 0x80000000;
    local_48 = 0;
    local_40 = sVar9;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,auVar23)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    a_20.mantissa._0_4_ = &local_158;
    local_164 = local_34;
    local_168 = local_38;
    _local_160 = CONCAT22(uStack_15e,local_30);
    uVar25 = (undefined2)local_38;
    b_20.mantissa._4_4_ = local_16c;
    b_20.mantissa._0_4_ = local_170;
    b_20.exponent = uVar25;
    b_20._10_2_ = (short)(local_38 >> 0x10);
    b_20._12_4_ = local_34;
    a_20.mantissa._4_4_ = local_15c;
    a_20._8_8_ = local_178;
    __divxf3(a_20,b_20);
    local_54 = uVar3;
    local_58 = uVar13;
    local_50 = uVar6;
    local_40 = local_150 ^ 0x8000;
    local_44 = local_154;
    local_48 = local_158;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_16c,local_170)));
    local_44 = local_34;
    local_48 = local_38;
    local_40 = local_30;
    local_58 = uVar21;
    local_54 = uVar20;
    local_50 = uVar22;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_16c,local_170)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_148 = local_38;
    local_144 = local_34;
    _local_140 = CONCAT22(uStack_13e,local_30);
    uVar25 = (undefined2)local_38;
    uVar16 = 0;
    uVar17 = 0x4000;
    a_21.mantissa._0_4_ = &local_138;
    b_21.exponent = uVar25;
    b_21.mantissa = 0x4000;
    b_21._10_2_ = (short)(local_38 >> 0x10);
    b_21._12_4_ = local_34;
    a_21.mantissa._4_4_ = local_34;
    a_21._8_8_ = 0x8000000000000000;
    __mulxf3(a_21,b_21);
    local_54 = 0x80000000;
    local_40 = local_130 ^ 0x8000;
    local_44 = local_134;
    local_48 = local_138;
    local_58 = 0;
    local_50 = sVar9;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
    if (bVar2) {
      local_124 = local_34;
      local_128 = local_38;
      puVar15 = &local_128;
      local_120 = local_30 ^ 0x8000;
    }
    else {
      puVar1 = auStack_10e + 3;
      uVar20 = (uint)puVar1 & 3;
      *(uint *)(puVar1 + -uVar20) =
           *(uint *)(puVar1 + -uVar20) & -1 << (uVar20 + 1) * 8 | local_390 >> (3 - uVar20) * 8;
      local_118 = local_38;
      local_110 = local_30;
      local_10a = local_38c;
      local_114 = local_34;
      puVar15 = &local_118;
      uVar20 = (uint)auStack_10e & 3;
      puVar19 = (uint *)(auStack_10e + -uVar20);
      *puVar19 = *puVar19 & 0xffffffffU >> (4 - uVar20) * 8 | local_390 << uVar20 * 8;
    }
    puVar18[3] = puVar15[3];
    puVar18[2] = puVar15[2];
    puVar18[1] = puVar15[1];
    *puVar18 = *puVar15;
  }
  else if (in_a3 == 0) {
    *puVar18 = local_38;
    *(ushort *)(puVar18 + 2) = local_30;
    puVar18[1] = local_34;
    *(undefined2 *)((int)puVar18 + 0xe) = local_50c;
    *(uint *)((int)puVar18 + 10) = local_510;
  }
  else {
    local_54 = local_34;
    local_58 = local_38;
    local_50 = local_30;
    local_44 = 0x80000000;
    local_40 = 0x401f;
    local_48 = 0;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_54 = local_34;
    local_58 = local_38;
    local_50 = local_30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = 0x80000000;
    local_40 = 0xc01f;
    local_48 = 0;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
    uVar8 = local_30;
    uVar7 = local_34;
    uVar4 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_54 = local_34;
    local_58 = local_38;
    local_50 = local_30;
    local_40 = uVar22 ^ 0x8000;
    local_48 = uVar21;
    local_44 = uVar20;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
    local_54 = uVar3;
    local_58 = uVar13;
    local_50 = uVar6;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = local_30 ^ 0x8000;
    local_44 = local_34;
    local_48 = local_38;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
    uVar22 = local_30;
    uVar3 = local_34;
    uVar13 = local_38;
    local_104 = uVar14;
    local_108 = uVar11;
    local_100 = uVar12;
    uStack_fe = (undefined2)local_510;
    uStack_fc = (undefined2)(local_510 >> 0x10);
    uStack_fa = local_50c;
    uVar25 = (undefined2)uVar11;
    uVar16 = 0;
    uVar17 = 0xbfff;
    a_22.mantissa._0_4_ = &local_f8;
    b_22.exponent = uVar25;
    b_22.mantissa = 0xbfff;
    b_22._10_2_ = (short)(uVar11 >> 0x10);
    b_22._12_4_ = uVar14;
    a_22.mantissa._4_4_ = uVar14;
    a_22._8_8_ = 0x8000000000000000;
    __divxf3(a_22,b_22);
    uVar20 = (uint)(auStack_ee + 3) & 3;
    local_44 = 0x80000000;
    local_40 = 0x401f;
    local_48 = 0;
    uVar21 = (uint)auStack_ee & 3;
    uVar20 = (*(int *)(auStack_ee + 3 + -uVar20) << (3 - uVar20) * 8 |
             extraout_at_01 & 0xffffffffU >> (uVar20 + 1) * 8) & -1 << (4 - uVar21) * 8 |
             *(uint *)(auStack_ee + -uVar21) >> uVar21 * 8;
    local_7a = local_ea;
    local_54 = local_f4;
    uStack_7e = (undefined2)uVar20;
    uStack_7c = (undefined2)(uVar20 >> 0x10);
    local_58 = local_f8;
    local_50 = local_f0;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = 0x80000000;
    local_54 = local_34;
    local_58 = local_38;
    local_50 = local_30;
    local_40 = 0xc01f;
    local_48 = 0;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar16,uVar17)));
    uVar6 = local_30;
    uVar11 = local_34;
    uVar21 = local_38;
    a_23.mantissa._0_4_ = &local_c8;
    uVar20 = (uint)auStack_cb & 3;
    puVar19 = (uint *)(auStack_cb + -uVar20);
    *puVar19 = *puVar19 & -1 << (uVar20 + 1) * 8 | uVar10 >> (3 - uVar20) * 8;
    local_d4 = uVar7;
    local_e4 = uVar11;
    local_e8 = uVar21;
    local_e0 = CONCAT22(local_e0._2_2_,uVar6);
    local_d8 = uVar4;
    _local_d0 = CONCAT22(auStack_ce._0_2_,uVar8);
    stack0xffffff34 = CONCAT22(local_512,stack0xffffff34);
    uVar20 = (uint)auStack_ce & 3;
    puVar19 = (uint *)(auStack_ce + -uVar20);
    *puVar19 = *puVar19 & 0xffffffffU >> (4 - uVar20) * 8 | uVar10 << uVar20 * 8;
    uVar25 = (undefined2)uVar4;
    a_23._12_4_ = uVar11;
    a_23._8_4_ = uVar21;
    b_23.mantissa._4_4_ = local_dc;
    b_23.mantissa._0_4_ = local_e0;
    b_23.exponent = uVar25;
    b_23._10_2_ = (short)(uVar4 >> 0x10);
    b_23._12_4_ = uVar7;
    a_23.mantissa._4_4_ = stack0xffffff34;
    uVar16 = local_e0;
    __mulxf3(a_23,b_23);
    local_54 = 0x80000000;
    local_50 = 0x3fff;
    local_58 = 0;
    local_44 = local_c4;
    local_48 = local_c8;
    local_40 = local_c0;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_dc,uVar16)));
    uVar12 = local_30;
    uVar14 = local_34;
    uVar20 = local_38;
    local_b4 = uVar11;
    local_b8 = uVar21;
    local_b0 = CONCAT22(local_b0._2_2_,uVar6);
    a_24.mantissa._0_4_ = &local_98;
    local_a8 = uVar13;
    local_a4 = uVar3;
    local_a0 = uVar22;
    uStack_9a = local_38c;
    uStack_9e = (undefined2)local_390;
    uStack_9c = (undefined2)(local_390 >> 0x10);
    a_24.mantissa._6_2_ = local_38c;
    a_24.mantissa._4_2_ = uStack_9c;
    uVar25 = (undefined2)uVar13;
    a_24._12_4_ = uVar11;
    a_24._8_4_ = uVar21;
    b_24.mantissa._4_4_ = local_ac;
    b_24.mantissa._0_4_ = local_b0;
    b_24.exponent = uVar25;
    b_24._10_2_ = (short)(uVar13 >> 0x10);
    b_24._12_4_ = uVar3;
    uVar16 = local_b0;
    __mulxf3(a_24,b_24);
    local_54 = uVar14;
    local_58 = uVar20;
    local_50 = uVar12;
    local_44 = local_94;
    local_48 = local_98;
    local_40 = local_90;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_ac,uVar16)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    a_25.mantissa._0_4_ = &local_68;
    local_84 = local_f4;
    local_78 = local_38;
    local_74 = local_34;
    local_88 = local_f8;
    _local_70 = CONCAT22(uStack_6e,local_30);
    uVar25 = (undefined2)local_38;
    uVar17 = CONCAT22(local_7a,uStack_7c);
    uVar16 = CONCAT22(uStack_7e,local_f0);
    a_25._12_4_ = local_f4;
    a_25._8_4_ = local_f8;
    b_25.mantissa._4_4_ = uVar17;
    b_25.mantissa._0_4_ = uVar16;
    b_25.exponent = uVar25;
    b_25._10_2_ = (short)(local_38 >> 0x10);
    b_25._12_4_ = local_34;
    a_25.mantissa._4_4_ = local_6c;
    __mulxf3(a_25,b_25);
    local_54 = uVar11;
    local_58 = uVar21;
    local_50 = uVar6;
    local_44 = local_64;
    local_48 = local_68;
    local_40 = local_60;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar17,uVar16)));
    puVar18[1] = local_34;
    *puVar18 = local_38;
    *(ushort *)(puVar18 + 2) = local_30;
  }
  return;
}

