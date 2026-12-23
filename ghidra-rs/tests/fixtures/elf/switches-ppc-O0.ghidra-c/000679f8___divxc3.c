
/* WARNING: Removing unreachable block (ram,0x00067b6c) */
/* WARNING: Type propagation algorithm not settling */

compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *
__divxc3(compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *__return_storage_ptr__,
        compiler_rt_f80__struct_2_Abi *lhs_real,compiler_rt_f80__struct_2_Abi *lhs_imag,
        compiler_rt_f80__struct_2_Abi *rhs_real,compiler_rt_f80__struct_2_Abi *rhs_imag)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_comparef_Order cVar3;
  compiler_rt_f80__struct_2_Abi *pcVar5;
  ulonglong uVar4;
  compiler_rt_f80__struct_2_Abi *pcVar6;
  undefined1 *puVar7;
  ulonglong uVar8;
  compiler_rt_f80__struct_2_Abi *b;
  ulonglong uVar9;
  longlong lVar10;
  uint uVar11;
  undefined1 *puVar12;
  longlong lVar13;
  undefined1 *puVar14;
  uint uVar15;
  undefined1 *puVar16;
  undefined1 *puVar17;
  undefined1 *puVar18;
  u16 *puVar19;
  uint uVar20;
  undefined4 *puVar21;
  undefined1 *puVar22;
  undefined1 *puVar23;
  undefined1 *puVar24;
  undefined1 *puVar25;
  undefined1 *puVar26;
  undefined1 *puVar27;
  uint uVar28;
  u16 *puVar29;
  compiler_rt_f80__struct_2_Abi *in_stack_00000018;
  compiler_rt_f80__struct_2_Abi *in_stack_0000001c;
  ushort in_stack_00000022;
  compiler_rt_f80__struct_2_Abi *in_stack_00000040;
  int in_stack_00000044;
  ushort in_stack_0000004a;
  compiler_rt_f80__struct_2_Abi *in_stack_00000068;
  compiler_rt_f80__struct_2_Abi *in_stack_0000006c;
  ushort in_stack_00000072;
  int local_530;
  compiler_rt_f80__struct_2_Abi *local_4ec;
  u16 uStack_4e6;
  compiler_rt_f80__struct_2_Abi *local_4e4;
  undefined1 uStack_4c9;
  undefined1 uStack_4c5;
  compiler_rt_f80__struct_2_Abi *local_4c4;
  undefined1 uStack_4bd;
  undefined1 uStack_4b9;
  compiler_rt_f80__struct_2_Abi *local_478;
  compiler_rt_f80__struct_2_Abi *local_474;
  u16 local_470;
  undefined1 local_46e;
  undefined1 local_46d;
  undefined1 local_46c;
  undefined1 local_46b;
  undefined1 local_46a;
  undefined1 local_469;
  compiler_rt_f80__struct_2_Abi *local_468;
  compiler_rt_f80__struct_2_Abi *local_464;
  u16 local_460;
  undefined1 local_45e;
  undefined1 local_45d;
  undefined1 local_45c;
  undefined1 local_45b;
  undefined1 local_45a;
  undefined1 local_459;
  undefined4 local_458;
  undefined4 local_454;
  undefined4 local_450;
  undefined4 local_44c;
  undefined4 local_448;
  compiler_rt_f80__struct_2_Abi *local_444;
  undefined4 local_440;
  undefined4 local_43c;
  undefined4 local_438;
  undefined4 local_434;
  undefined4 local_430;
  compiler_rt_f80__struct_2_Abi *local_42c;
  undefined4 local_428;
  undefined4 local_424;
  undefined4 local_420;
  undefined4 local_41c;
  undefined4 local_418;
  undefined4 local_414;
  undefined4 local_410;
  undefined4 local_40c;
  undefined4 local_408;
  uint local_404;
  undefined4 local_400;
  undefined4 local_3fc;
  compiler_rt_f80__struct_2_Abi *local_3f8;
  compiler_rt_f80__struct_2_Abi *local_3f4;
  u16 local_3f0;
  undefined1 local_3ee;
  undefined1 local_3ed;
  undefined1 local_3ec;
  undefined1 local_3eb;
  undefined1 local_3ea;
  undefined1 local_3e9;
  compiler_rt_f80__struct_2_Abi *local_3e8 [4];
  undefined1 local_3d8 [16];
  compiler_rt_f80__struct_2_Abi *local_3c8 [4];
  compiler_rt_f80__struct_2_Abi *local_3b8;
  compiler_rt_f80__struct_2_Abi *local_3b4;
  u16 local_3b0;
  undefined1 local_3ae;
  undefined1 local_3ad;
  undefined1 local_3ac;
  undefined1 local_3ab;
  undefined1 local_3aa;
  undefined1 local_3a9;
  compiler_rt_f80__struct_2_Abi *local_3a8 [4];
  undefined1 local_398 [16];
  compiler_rt_f80__struct_2_Abi *local_388 [4];
  undefined4 local_378;
  undefined4 local_374;
  undefined4 local_370;
  uint local_36c;
  undefined4 local_368;
  undefined4 local_364;
  undefined4 local_360;
  undefined4 local_35c;
  undefined4 local_358;
  undefined4 local_354;
  undefined4 local_350;
  undefined4 local_34c;
  undefined4 local_348;
  compiler_rt_f80__struct_2_Abi *local_344;
  undefined4 local_340;
  undefined4 local_33c;
  undefined4 local_338;
  undefined4 local_334;
  undefined4 local_330;
  undefined4 local_32c;
  undefined4 local_328;
  uint local_324;
  undefined4 local_320;
  undefined4 local_31c;
  undefined4 local_318;
  undefined4 local_314;
  undefined4 local_310;
  uint local_30c;
  undefined4 local_308;
  undefined4 local_304;
  undefined4 local_300;
  undefined4 local_2fc;
  compiler_rt_f80__struct_2_Abi *local_2f8;
  compiler_rt_f80__struct_2_Abi *local_2f4;
  u16 local_2f0;
  undefined1 local_2ee;
  undefined1 local_2ed;
  undefined1 local_2ec;
  undefined1 local_2eb;
  undefined1 local_2ea;
  undefined1 local_2e9;
  compiler_rt_f80__struct_2_Abi *local_2e8 [4];
  undefined1 local_2d8 [16];
  compiler_rt_f80__struct_2_Abi *local_2c8 [4];
  compiler_rt_f80__struct_2_Abi *local_2b8;
  compiler_rt_f80__struct_2_Abi *local_2b4;
  u16 local_2b0;
  undefined1 local_2ae;
  undefined1 local_2ad;
  undefined1 local_2ac;
  undefined1 local_2ab;
  undefined1 local_2aa;
  undefined1 local_2a9;
  compiler_rt_f80__struct_2_Abi *local_2a8 [4];
  undefined1 local_298 [16];
  compiler_rt_f80__struct_2_Abi *local_288 [4];
  undefined4 local_278;
  undefined4 local_274;
  undefined4 local_270;
  compiler_rt_f80__struct_2_Abi *local_26c;
  undefined4 local_268;
  undefined4 local_264;
  undefined4 local_260;
  undefined4 local_25c;
  undefined4 local_258;
  undefined4 local_254;
  undefined4 local_250;
  uint local_24c;
  undefined4 local_248;
  undefined4 local_244;
  undefined4 local_240;
  undefined4 local_23c;
  undefined4 local_238;
  undefined4 local_234;
  undefined4 local_230;
  uint local_22c;
  undefined4 local_228;
  undefined4 local_224;
  undefined4 local_220;
  undefined4 local_21c;
  undefined4 local_218;
  undefined4 local_214;
  undefined4 local_210;
  compiler_rt_f80__struct_2_Abi *local_20c;
  undefined4 local_208;
  undefined4 local_204;
  undefined4 local_200;
  undefined4 local_1fc;
  undefined4 local_1f8;
  undefined4 local_1f4;
  undefined4 local_1f0;
  uint local_1ec;
  undefined4 local_1e8;
  undefined4 local_1e4;
  undefined4 local_1e0;
  undefined4 local_1dc;
  compiler_rt_f80__struct_2_Abi local_1d8;
  compiler_rt_f80__struct_2_Abi *local_1c8 [3];
  byte local_1bb;
  undefined1 local_1b8 [16];
  compiler_rt_f80__struct_2_Abi *local_1a8 [4];
  compiler_rt_f80__struct_2_Abi local_198;
  compiler_rt_f80__struct_2_Abi *local_188 [3];
  byte local_17b;
  undefined1 local_178 [16];
  compiler_rt_f80__struct_2_Abi *local_168 [4];
  compiler_rt_f80__struct_2_Abi *local_158;
  compiler_rt_f80__struct_2_Abi *local_154;
  compiler_rt_f80__struct_2_Abi local_148;
  compiler_rt_f80__struct_2_Abi *local_138 [3];
  byte local_12b;
  compiler_rt_f80__struct_2_Abi *local_128;
  uint local_124;
  ushort local_120;
  undefined1 local_118 [16];
  compiler_rt_f80__struct_2_Abi *local_108;
  int local_104;
  ushort local_100;
  compiler_rt_f80__struct_2_Abi local_f8;
  compiler_rt_f80__struct_2_Abi *local_e8;
  compiler_rt_f80__struct_2_Abi *local_e4;
  ushort local_e0;
  undefined4 local_d8;
  undefined4 local_d4;
  u16 local_d0;
  undefined4 local_ce;
  undefined2 local_ca;
  compiler_rt_f80__struct_2_Abi *local_c8;
  compiler_rt_f80__struct_2_Abi *local_c4;
  u16 local_c0;
  undefined1 local_be;
  undefined1 local_bd;
  undefined1 local_bc;
  undefined1 local_bb;
  undefined1 local_ba;
  undefined1 local_b9;
  undefined4 local_b8;
  undefined4 local_b4;
  u16 local_b0;
  undefined4 local_ae;
  undefined2 local_aa;
  compiler_rt_f80__struct_2_Abi *local_a8;
  compiler_rt_f80__struct_2_Abi *local_a4;
  u16 local_a0;
  undefined1 local_9e;
  undefined1 local_9d;
  undefined1 local_9c;
  undefined1 local_9b;
  undefined1 local_9a;
  undefined1 local_99;
  undefined1 local_97;
  undefined1 local_96;
  undefined1 local_95;
  undefined1 local_94;
  undefined1 local_93;
  undefined1 local_92 [2];
  u16 local_90 [4];
  undefined4 local_88 [2];
  undefined1 local_7f;
  undefined1 local_7e [6];
  u16 local_78 [4];
  undefined1 uStack_6f;
  undefined1 uStack_6e;
  undefined1 uStack_6d;
  undefined1 uStack_6c;
  undefined1 uStack_6b;
  undefined1 auStack_6a [2];
  u16 auStack_68 [4];
  undefined4 auStack_60 [2];
  undefined1 uStack_57;
  undefined1 uStack_56;
  undefined1 uStack_55;
  undefined1 uStack_54;
  undefined1 uStack_53;
  undefined1 auStack_52 [2];
  u16 auStack_50 [40];
  
                    /* Unresolved local var: f80 b@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: f80 c@[???]
                       Unresolved local var: f80 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: compiler_rt.Complex(f80) result@[???] */
  pcVar5 = (compiler_rt_f80__struct_2_Abi *)(uint)in_stack_00000022;
  __fmaxx((compiler_rt_f80__struct_2_Abi *)&local_128,pcVar5,in_stack_00000040);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: i32 e@[???] */
  uVar8 = (ulonglong)local_120 & 0x7fff;
  uVar4 = ZEXT48(local_128);
  if (uVar8 == 0x7fff) {
    lVar10 = -0x80000000;
    bVar1 = 0x80000000 < uVar4;
    local_128 = (compiler_rt_f80__struct_2_Abi *)(uVar4 ^ 0x80000000);
    if ((uVar4 ^ 0x80000000) == 0) {
      bVar1 = local_124 != 0;
    }
    if (!bVar1) {
      lVar10 = 0x7fffffff;
    }
LAB_00067bc4:
    local_530 = (int)lVar10;
    if ((lVar10 + 0x80000001U & 0xffffffff) < 2) goto LAB_00067be0;
    ldexp__func_42((f80 *)&local_108,(i32)local_118);
    local_128 = &local_f8;
    ldexp__func_42((f80 *)&local_e8,(i32)local_128);
    local_4ec = local_e4;
    in_stack_00000044 = local_104;
    in_stack_00000040 = local_108;
    in_stack_00000068 = local_e8;
    in_stack_0000004a = local_100;
    in_stack_00000072 = local_e0;
  }
  else {
    if ((local_120 & 0x7fff) != 0) {
      lVar10 = uVar8 - 0x3fff;
      goto LAB_00067bc4;
    }
    if ((local_124 != 0 || (local_120 & 0x7fff) != 0) || uVar4 != 0) {
      uVar9 = ((ulonglong)local_120 & 0x7fff) << 0x10 | (ulonglong)((uint)local_128 >> 0x10);
      if (uVar9 == 0) {
        lVar10 = LZCOUNT((int)local_128 << 0x10 | local_124 >> 0x10) + 0x20;
        if ((local_124 & 0xffff) == 0) goto LAB_00067ba0;
LAB_00067b10:
        lVar13 = LZCOUNT(local_124 << 0x10);
      }
      else {
        lVar10 = LZCOUNT((int)uVar9);
        if ((local_124 & 0xffff) != 0) goto LAB_00067b10;
LAB_00067ba0:
        lVar13 = 0x40;
      }
      local_124 = local_124 | (uint)local_128;
      uVar8 = uVar4 & 0xffff | uVar8;
      local_128 = (compiler_rt_f80__struct_2_Abi *)uVar8;
      if (local_124 >> 0x10 == 0 && uVar8 == 0) {
        lVar10 = lVar13 + 0x40;
      }
      lVar10 = -0x3fee - lVar10;
      goto LAB_00067bc4;
    }
    local_530 = -0x80000000;
LAB_00067be0:
    local_4ec = in_stack_0000006c;
  }
  uVar28 = (uint)in_stack_00000072;
  uVar20 = (uint)in_stack_0000004a;
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_138,local_128,in_stack_00000040);
  __mulxf3(&local_148,local_128,in_stack_00000068);
  __addxf3((compiler_rt_f80__struct_2_Abi *)&local_158,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_12b,local_138[0]);
  pcVar6 = in_stack_00000040;
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_168,in_stack_00000040,lhs_imag);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_178,pcVar6,in_stack_00000018);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_188,
           (compiler_rt_f80__struct_2_Abi *)local_178._4_4_,local_168[0]);
  __divxf3(&local_198,(compiler_rt_f80__struct_2_Abi *)(uint)local_17b,local_188[0]);
  local_ca = local_198._14_2_;
  local_d0 = local_198.exponent;
  local_ce = local_198._10_4_;
  local_d4 = local_198.mantissa._4_4_;
  local_d8 = local_198.mantissa._0_4_;
  ldexp__func_42((f80 *)&local_c8,(i32)&local_d8);
  local_4c4 = local_c8;
  uStack_4bd = local_bc;
  uStack_4b9 = local_bb;
  uStack_4c5 = local_ba;
  uStack_4c9 = local_b9;
  pcVar6 = in_stack_00000040;
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1a8,in_stack_00000040,in_stack_00000018);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1b8,pcVar6,lhs_imag);
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_1c8,
           (compiler_rt_f80__struct_2_Abi *)local_1b8._4_4_,local_1a8[0]);
  __divxf3(&local_1d8,(compiler_rt_f80__struct_2_Abi *)(uint)local_1bb,local_1c8[0]);
  local_b0 = local_1d8.exponent;
  local_ae = local_1d8._10_4_;
  local_aa = local_1d8._14_2_;
  local_b4 = local_1d8.mantissa._4_4_;
  local_b8 = local_1d8.mantissa._0_4_;
  ldexp__func_42((f80 *)&local_a8,(i32)&local_b8);
  uStack_4e6 = local_c0;
  local_4e4 = local_c4;
  cVar3 = __cmpxf2(local_c8,local_c4);
  puVar24 = &uStack_6f;
  puVar7 = &uStack_6e;
  puVar12 = &uStack_6d;
  puVar14 = &uStack_6c;
  puVar16 = &uStack_6b;
  puVar18 = auStack_6a;
  puVar19 = auStack_68;
  puVar21 = auStack_60;
  puVar17 = &uStack_57;
  puVar25 = &uStack_56;
  puVar22 = &uStack_55;
  puVar27 = &uStack_54;
  puVar26 = &uStack_53;
  puVar23 = auStack_52;
  puVar29 = auStack_50;
  if ((cVar3 == eq) || (cVar3 = __cmpxf2(local_a8,local_a4), cVar3 == eq)) goto LAB_000693c8;
  cVar3 = __cmpxf2(local_158,local_154);
  if (cVar3 == eq) {
    pcVar6 = rhs_real;
    cVar3 = __cmpxf2(lhs_imag,rhs_real);
    if (cVar3 != eq) {
      pcVar6 = in_stack_0000001c;
      cVar3 = __cmpxf2(in_stack_00000018,in_stack_0000001c);
      if (cVar3 != eq) goto LAB_00068454;
    }
                    /* Unresolved local var: u80 sign_bit_mask@[???] */
    __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_468,pcVar6,
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    local_4e4 = local_464;
    local_4c4 = local_468;
    uStack_4e6 = local_460;
    uStack_4bd = local_45c;
    uStack_4b9 = local_45b;
    uStack_4c5 = local_45a;
    uStack_4c9 = local_459;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_478,pcVar6,
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    puVar24 = &local_97;
    puVar7 = &local_96;
    puVar12 = &local_95;
    puVar14 = &local_94;
    puVar16 = &local_93;
    puVar18 = local_92;
    puVar19 = local_90;
    puVar21 = local_88;
    puVar17 = &local_7f;
    puVar25 = local_7e;
    puVar22 = local_7e + 1;
    puVar27 = local_7e + 2;
    puVar26 = local_7e + 3;
    puVar23 = local_7e + 4;
    puVar29 = local_78;
    local_a8 = local_478;
    local_a4 = local_474;
    local_a0 = local_470;
    local_9e = local_46e;
    local_9d = local_46d;
    local_9c = local_46c;
    local_9b = local_46b;
    local_9a = local_46a;
    local_99 = local_469;
    local_bd = local_45d;
    local_be = local_45e;
    goto LAB_000693c8;
  }
LAB_00068454:
                    /* Unresolved local var: u80 remove_sign@[???] */
  local_1ec = (uint)rhs_imag & 0xffff;
  local_1dc = 0;
  local_1e0 = 0;
  local_1e4 = 0;
  local_1e8 = 0;
  local_1f0 = 0;
  local_1f4 = 0;
  local_1f8 = 0;
  uVar11 = (uint)rhs_imag & 0x7fff;
  uVar15 = (uint)rhs_real | uVar11 ^ 0x7fff | (uint)lhs_imag ^ 0x80000000;
  uVar8 = ZEXT48(in_stack_00000040);
  if (uVar15 == 0) {
LAB_00068538:
                    /* Unresolved local var: u80 remove_sign@[???] */
    local_21c = 0;
    bVar1 = true;
    local_220 = 0;
    local_224 = 0;
    local_228 = 0;
    local_230 = 0;
    local_234 = 0;
    local_238 = 0;
    bVar2 = true;
    local_22c = uVar20;
    if (uVar8 < 0x80000000) {
      bVar1 = false;
      if (uVar8 == 0x80000000) goto LAB_00068584;
LAB_000687f0:
      if (0x7ffe < (uVar20 & 0x7fff)) goto LAB_0006858c;
LAB_000687fc:
      bVar2 = false;
      if ((uVar20 & 0x7fff) == 0x7fff) goto LAB_00068594;
LAB_00068808:
      if (bVar2) goto LAB_00068d9c;
    }
    else {
      if (uVar8 != 0x80000000) goto LAB_000687f0;
LAB_00068584:
      bVar1 = true;
      if ((uVar20 & 0x7fff) < 0x7fff) goto LAB_000687fc;
LAB_0006858c:
      if ((uVar20 & 0x7fff) != 0x7fff) goto LAB_00068808;
LAB_00068594:
      if (bVar1) goto LAB_00068d9c;
    }
                    /* Unresolved local var: u80 remove_sign@[???] */
    local_23c = 0;
    bVar1 = true;
    local_240 = 0;
    local_244 = 0;
    local_248 = 0;
    local_250 = 0;
    local_254 = 0;
    local_258 = 0;
    bVar2 = true;
    local_24c = uVar28;
    if (in_stack_00000068 < (compiler_rt_f80__struct_2_Abi *)0x80000000) {
      bVar1 = false;
      if (in_stack_00000068 == (compiler_rt_f80__struct_2_Abi *)0x80000000) goto LAB_00068860;
LAB_00068d78:
      if (0x7ffe < (uVar28 & 0x7fff)) goto LAB_00068868;
LAB_00068d84:
      bVar2 = false;
      if ((uVar28 & 0x7fff) == 0x7fff) goto LAB_00068870;
LAB_00068d90:
      if (bVar2) goto LAB_00068d9c;
    }
    else {
      if (in_stack_00000068 != (compiler_rt_f80__struct_2_Abi *)0x80000000) goto LAB_00068d78;
LAB_00068860:
      bVar1 = true;
      if ((uVar28 & 0x7fff) < 0x7fff) goto LAB_00068d84;
LAB_00068868:
      if ((uVar28 & 0x7fff) != 0x7fff) goto LAB_00068d90;
LAB_00068870:
      if (bVar1) goto LAB_00068d9c;
    }
    uVar20 = 0x3fff;
    local_404 = 0x3fff;
                    /* Unresolved local var: f80 boxed_a@[???]
                       Unresolved local var: f80 boxed_b@[???] */
    if (uVar15 != 0) {
      local_404 = 0;
    }
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
    local_408 = 0;
    local_404 = (uint)rhs_imag & 0x8000 | local_404;
                    /* Unresolved local var: u80 remove_sign@[???] */
    local_40c = 0;
    local_410 = 0;
    local_414 = 0;
    local_418 = 0;
    local_3fc = 0;
    local_400 = 0;
    local_41c = 0;
    local_420 = 0;
    local_424 = 0;
    local_428 = 0;
    local_430 = 0;
    local_434 = 0;
    local_438 = 0;
    uVar8 = ZEXT48(in_stack_0000001c) | ZEXT48(pcVar5) & 0x7fff ^ 0x7fff |
            ZEXT48(in_stack_00000018) ^ 0xffffffff80000000;
    pcVar6 = (compiler_rt_f80__struct_2_Abi *)((uint)(LZCOUNT(uVar15) << 0x1a) & 0x80000000);
    b = (compiler_rt_f80__struct_2_Abi *)((uint)(LZCOUNT((int)uVar8) << 0x1a) & 0x80000000);
    if (uVar8 != 0) {
      uVar20 = 0;
    }
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
    local_448 = 0;
    local_444 = (compiler_rt_f80__struct_2_Abi *)(uVar20 | (uint)pcVar5 & 0x8000);
    local_44c = 0;
    local_450 = 0;
    local_454 = 0;
    local_458 = 0;
    local_43c = 0;
    local_440 = 0;
    local_42c = pcVar5;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_388,local_444,pcVar6);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_398,local_4ec,b);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_3a8,
             (compiler_rt_f80__struct_2_Abi *)local_398._4_4_,local_388[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_3b8,local_3a8[0],
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    local_4e4 = local_3b4;
    local_4c4 = local_3b8;
    uStack_4e6 = local_3b0;
    uStack_4bd = local_3ac;
    uStack_4b9 = local_3ab;
    uStack_4c5 = local_3aa;
    uStack_4c9 = local_3a9;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_3c8,in_stack_00000040,b);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_3d8,local_4ec,pcVar6);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_3e8,
             (compiler_rt_f80__struct_2_Abi *)local_3d8._4_4_,local_3c8[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_3f8,local_3e8[0],
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    puVar24 = &local_97;
    puVar7 = &local_96;
    puVar12 = &local_95;
    puVar14 = &local_94;
    puVar16 = &local_93;
    puVar18 = local_92;
    puVar19 = local_90;
    puVar21 = local_88;
    puVar17 = &local_7f;
    puVar25 = local_7e;
    puVar22 = local_7e + 1;
    puVar27 = local_7e + 2;
    puVar26 = local_7e + 3;
    puVar23 = local_7e + 4;
    puVar29 = local_78;
    local_a8 = local_3f8;
    local_a4 = local_3f4;
    local_a0 = local_3f0;
    local_9e = local_3ee;
    local_9d = local_3ed;
    local_9c = local_3ec;
    local_9b = local_3eb;
    local_9a = local_3ea;
    local_99 = local_3e9;
    local_bd = local_3ad;
    local_be = local_3ae;
    goto LAB_000693c8;
  }
                    /* Unresolved local var: u80 remove_sign@[???] */
  local_1fc = 0;
  local_200 = 0;
  local_204 = 0;
  local_208 = 0;
  local_210 = 0;
  local_214 = 0;
  local_218 = 0;
  local_20c = pcVar5;
  if ((in_stack_0000001c == (compiler_rt_f80__struct_2_Abi *)0x0 &&
      ((uint)pcVar5 & 0x7fff) == 0x7fff) && ZEXT48(in_stack_00000018) == 0xffffffff80000000)
  goto LAB_00068538;
LAB_00068d9c:
  if (local_530 != 0x7fffffff) goto LAB_000693c8;
  bVar1 = true;
  bVar2 = true;
  if (lhs_imag < (compiler_rt_f80__struct_2_Abi *)0x80000000) {
    bVar1 = false;
    if (lhs_imag == (compiler_rt_f80__struct_2_Abi *)0x80000000) goto LAB_00068dd8;
LAB_00069348:
    if (0x7ffe < uVar11) goto LAB_00068de8;
LAB_0006935c:
    bVar2 = false;
    if (uVar11 == 0x7fff) goto LAB_00068df4;
LAB_0006936c:
    if (bVar2) goto LAB_000693c8;
  }
  else {
    if (lhs_imag != (compiler_rt_f80__struct_2_Abi *)0x80000000) goto LAB_00069348;
LAB_00068dd8:
    bVar1 = true;
    if (uVar11 < 0x7fff) goto LAB_0006935c;
LAB_00068de8:
    if (uVar11 != 0x7fff) goto LAB_0006936c;
LAB_00068df4:
    if (bVar1) goto LAB_000693c8;
  }
                    /* Unresolved local var: u80 remove_sign@[???] */
  local_25c = 0;
  local_260 = 0;
  local_264 = 0;
  local_268 = 0;
  local_270 = 0;
  local_274 = 0;
  local_278 = 0;
  bVar1 = 0x7fffffff < in_stack_00000018;
  if (((uint)pcVar5 & 0x7fff) != 0x7fff) {
    bVar1 = 0x7ffe < ((uint)pcVar5 & 0x7fff);
  }
  if (!bVar1) {
                    /* Unresolved local var: f80 boxed_c@[???]
                       Unresolved local var: f80 boxed_d@[???]
                       Unresolved local var: u80 remove_sign@[???] */
    local_2fc = 0;
    local_300 = 0;
    local_304 = 0;
    local_324 = 0x3fff;
    local_308 = 0;
    local_310 = 0;
    local_314 = 0;
    local_318 = 0;
    uVar11 = 0x3fff;
    if ((in_stack_00000044 != 0 || (uVar20 & 0x7fff) != 0x7fff) || uVar8 != 0xffffffff80000000) {
      local_324 = 0;
    }
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
    local_328 = 0;
    local_324 = local_324 | uVar20 & 0x8000;
    local_32c = 0;
    local_330 = 0;
    local_334 = 0;
    local_338 = 0;
    local_31c = 0;
    local_320 = 0;
                    /* Unresolved local var: u80 remove_sign@[???] */
    local_35c = 0;
    local_360 = 0;
    local_364 = 0;
    local_368 = 0;
    local_370 = 0;
    local_374 = 0;
    local_378 = 0;
    if ((local_4ec != (compiler_rt_f80__struct_2_Abi *)0x0 || (uVar28 & 0x7fff) != 0x7fff) ||
        ZEXT48(in_stack_00000068) != 0xffffffff80000000) {
      uVar11 = 0;
    }
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
    pcVar6 = (compiler_rt_f80__struct_2_Abi *)(uVar11 | uVar28 & 0x8000);
    local_348 = 0;
    local_34c = 0;
    local_350 = 0;
    local_354 = 0;
    local_358 = 0;
    local_33c = 0;
    local_340 = 0;
    local_36c = uVar28;
    local_344 = pcVar6;
    local_30c = uVar20;
    local_26c = pcVar5;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_288,pcVar6,lhs_imag);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_298,pcVar6,in_stack_00000018);
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_2a8,
             (compiler_rt_f80__struct_2_Abi *)local_298._4_4_,local_288[0]);
    pcVar5 = local_2a8[0];
    __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_2b8,local_2a8[0],
             (compiler_rt_f80__struct_2_Abi *)0x0);
    local_4e4 = local_2b4;
    local_4c4 = local_2b8;
    uStack_4e6 = local_2b0;
    uStack_4bd = local_2ac;
    uStack_4b9 = local_2ab;
    uStack_4c5 = local_2aa;
    uStack_4c9 = local_2a9;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2c8,pcVar5,in_stack_00000018);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2d8,pcVar5,lhs_imag);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_2e8,
             (compiler_rt_f80__struct_2_Abi *)local_2d8._4_4_,local_2c8[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_2f8,local_2e8[0],
             (compiler_rt_f80__struct_2_Abi *)0x0);
    puVar24 = &local_97;
    puVar7 = &local_96;
    puVar12 = &local_95;
    puVar14 = &local_94;
    puVar16 = &local_93;
    puVar18 = local_92;
    puVar19 = local_90;
    puVar21 = local_88;
    puVar17 = &local_7f;
    puVar25 = local_7e;
    puVar22 = local_7e + 1;
    puVar27 = local_7e + 2;
    puVar26 = local_7e + 3;
    puVar23 = local_7e + 4;
    puVar29 = local_78;
    local_a8 = local_2f8;
    local_a4 = local_2f4;
    local_a0 = local_2f0;
    local_9e = local_2ee;
    local_9d = local_2ed;
    local_9c = local_2ec;
    local_9b = local_2eb;
    local_9a = local_2ea;
    local_99 = local_2e9;
    local_bd = local_2ad;
    local_be = local_2ae;
  }
LAB_000693c8:
  *puVar26 = local_bd;
  *puVar27 = uStack_4bd;
  *puVar22 = uStack_4b9;
  *puVar23 = local_be;
  *puVar25 = uStack_4c5;
  *puVar29 = uStack_4e6;
  *puVar17 = uStack_4c9;
  *puVar21 = local_a8;
  puVar21[1] = local_a4;
  *puVar19 = local_a0;
  *puVar18 = local_9e;
  *puVar16 = local_9d;
  *puVar14 = local_9c;
  *puVar12 = local_9b;
  *puVar7 = local_9a;
  *puVar24 = local_99;
  *(compiler_rt_f80__struct_2_Abi **)((int)&(__return_storage_ptr__->imag).mantissa + 4) = local_a4;
  *(compiler_rt_f80__struct_2_Abi **)&(__return_storage_ptr__->imag).mantissa = local_a8;
  *(compiler_rt_f80__struct_2_Abi **)((int)&(__return_storage_ptr__->real).mantissa + 4) = local_4e4
  ;
  (__return_storage_ptr__->imag).exponent = local_a0;
  *(compiler_rt_f80__struct_2_Abi **)&(__return_storage_ptr__->real).mantissa = local_4c4;
  (__return_storage_ptr__->real).exponent = uStack_4e6;
  return __return_storage_ptr__;
}

