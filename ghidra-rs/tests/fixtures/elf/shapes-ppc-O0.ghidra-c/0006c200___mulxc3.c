
/* WARNING: Removing unreachable block (ram,0x0006cc3c) */
/* WARNING: Removing unreachable block (ram,0x0006cec4) */
/* WARNING: Removing unreachable block (ram,0x0006ced8) */
/* WARNING: Removing unreachable block (ram,0x0006cef0) */
/* WARNING: Removing unreachable block (ram,0x0006cbf0) */

compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *
__mulxc3(compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *__return_storage_ptr__,
        compiler_rt_f80__struct_2_Abi *lhs_real,compiler_rt_f80__struct_2_Abi *lhs_imag,
        compiler_rt_f80__struct_2_Abi *rhs_real,compiler_rt_f80__struct_2_Abi *rhs_imag)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  bool bVar5;
  uint uVar6;
  compiler_rt_comparef_Order cVar7;
  ulonglong uVar8;
  compiler_rt_f80__struct_2_Abi *a;
  undefined1 *puVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined1 *puVar12;
  undefined1 *puVar13;
  u16 *puVar14;
  ulonglong uVar15;
  undefined1 *puVar16;
  ulonglong uVar17;
  undefined1 *puVar18;
  undefined4 *puVar19;
  undefined1 *puVar20;
  uint uVar21;
  uint uVar22;
  undefined1 *puVar23;
  ulonglong uVar24;
  uint uVar25;
  undefined1 *puVar26;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar27;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  compiler_rt_f80__struct_2_Abi *in_stack_00000018;
  uint in_stack_0000001c;
  ushort in_stack_00000022;
  compiler_rt_f80__struct_2_Abi *in_stack_00000040;
  compiler_rt_f80__struct_2_Abi *in_stack_00000044;
  ushort in_stack_0000004a;
  compiler_rt_f80__struct_2_Abi *in_stack_00000068;
  compiler_rt_f80__struct_2_Abi *in_stack_0000006c;
  ushort in_stack_00000072;
  compiler_rt_f80__struct_2_Abi *local_31c;
  compiler_rt_f80__struct_2_Abi *local_318;
  undefined1 *local_2f8;
  u16 *local_2f4;
  undefined1 *local_2f0;
  undefined1 uStack_2e9;
  u16 uStack_2e6;
  compiler_rt_f80__struct_2_Abi *local_2e4;
  compiler_rt_f80__struct_2_Abi *local_2e0;
  undefined1 uStack_2d9;
  undefined1 uStack_2d5;
  undefined1 uStack_2d1;
  undefined1 uStack_2cd;
  undefined1 uStack_2c9;
  compiler_rt_f80__struct_2_Abi *local_2c8;
  compiler_rt_f80__struct_2_Abi *local_2bc;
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
  compiler_rt_f80__struct_2_Abi *local_278;
  compiler_rt_f80__struct_2_Abi *local_274;
  u16 local_270;
  undefined1 local_26e;
  undefined1 local_26d;
  undefined1 local_26c;
  undefined1 local_26b;
  undefined1 local_26a;
  undefined1 local_269;
  compiler_rt_f80__struct_2_Abi *local_268 [4];
  undefined1 local_258 [16];
  compiler_rt_f80__struct_2_Abi *local_248 [4];
  undefined4 local_238;
  undefined4 local_234;
  undefined4 local_230;
  undefined4 local_22c;
  undefined4 local_228;
  uint local_224;
  undefined4 local_220;
  undefined4 local_21c;
  undefined4 local_218;
  undefined4 local_214;
  undefined4 local_210;
  undefined4 local_20c;
  undefined4 local_208;
  uint local_204;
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
  undefined4 local_1d8;
  undefined4 local_1d4;
  undefined4 local_1d0;
  uint local_1cc;
  undefined4 local_1c8;
  undefined4 local_1c4;
  undefined4 local_1c0;
  undefined4 local_1bc;
  undefined4 local_1b8;
  undefined4 local_1b4;
  undefined4 local_1b0;
  uint local_1ac;
  undefined4 local_1a8;
  undefined4 local_1a4;
  undefined4 local_1a0;
  undefined4 local_19c;
  undefined4 local_198;
  undefined4 local_194;
  undefined4 local_190;
  uint local_18c;
  undefined4 local_188;
  undefined4 local_184;
  undefined4 local_180;
  undefined4 local_17c;
  undefined4 local_178;
  undefined4 local_174;
  undefined4 local_170;
  uint local_16c;
  undefined4 local_168;
  undefined4 local_164;
  undefined4 local_160;
  undefined4 local_15c;
  undefined4 local_158;
  undefined4 local_154;
  undefined4 local_150;
  uint local_14c;
  undefined4 local_148;
  undefined4 local_144;
  undefined4 local_140;
  undefined4 local_13c;
  undefined4 local_138;
  undefined4 local_134;
  undefined4 local_130;
  undefined4 local_12c;
  undefined4 local_128;
  uint local_124;
  undefined4 local_120;
  undefined4 local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  uint local_104;
  undefined4 local_100;
  undefined4 local_fc;
  compiler_rt_f80__struct_2_Abi *local_f8;
  compiler_rt_f80__struct_2_Abi *local_f4;
  u16 local_f0;
  undefined1 local_ee;
  undefined1 local_ed;
  undefined1 local_ec;
  undefined1 local_eb;
  undefined1 local_ea;
  undefined1 local_e9;
  compiler_rt_f80__struct_2_Abi *local_e8;
  compiler_rt_f80__struct_2_Abi *local_e4;
  u16 local_e0;
  undefined1 local_de;
  undefined1 local_dd;
  undefined1 local_dc;
  undefined1 local_db;
  undefined1 local_da;
  undefined1 local_d9;
  compiler_rt_f80__struct_2_Abi local_d8;
  compiler_rt_f80__struct_2_Abi *local_c8;
  int local_c4;
  ushort local_c0;
  byte local_bb;
  compiler_rt_f80__struct_2_Abi local_b8;
  compiler_rt_f80__struct_2_Abi *local_a8;
  int local_a4;
  ushort local_a0;
  byte local_9b;
  undefined1 local_97;
  undefined1 local_96;
  undefined1 local_95;
  undefined1 local_94;
  undefined1 local_93 [3];
  u16 local_90 [4];
  undefined4 local_88 [2];
  undefined1 local_7f;
  undefined1 local_7e;
  undefined1 local_7d;
  undefined1 uStack_7c;
  undefined1 local_7b;
  undefined1 auStack_7a [2];
  u16 auStack_78 [4];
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
  u16 auStack_50 [2];
  uint local_4c;
  
  local_4c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
                    /* Unresolved local var: f80 b@[???]
                       Unresolved local var: f80 d@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: f80 c@[???]
                       Unresolved local var: f80 ac@[???]
                       Unresolved local var: f80 bc@[???]
                       Unresolved local var: f80 bd@[???]
                       Unresolved local var: f80 ad@[???] */
  uVar25 = (uint)in_stack_0000004a;
  __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_a8,lhs_real,lhs_imag);
  uVar21 = (uint)in_stack_00000072;
  __mulxf3(&local_b8,lhs_real,in_stack_00000018);
  local_318 = in_stack_0000006c;
  local_31c = in_stack_00000068;
  __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_c8,lhs_real,lhs_imag);
  uVar6 = (uint)local_c0;
  __mulxf3(&local_d8,lhs_real,in_stack_00000018);
  uVar22 = (uint)local_b8.exponent;
  __subxf3((compiler_rt_f80__struct_2_Abi *)&local_e8,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_9b,local_a8);
  __addxf3((compiler_rt_f80__struct_2_Abi *)&local_f8,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_bb,local_c8);
  uStack_2c9 = local_da;
  uStack_2cd = local_db;
  uStack_2d1 = local_dc;
  uStack_2d5 = local_dd;
  uStack_2d9 = local_de;
  uStack_2e6 = local_e0;
  local_2e0 = local_e8;
  local_2e4 = local_e4;
  cVar7 = __cmpxf2(local_e8,local_e4);
  local_2f0 = &uStack_54;
  puVar16 = &uStack_6f;
  puVar11 = &uStack_6e;
  puVar10 = &uStack_6d;
  puVar9 = &uStack_6c;
  puVar12 = &uStack_6b;
  puVar13 = auStack_6a;
  puVar14 = auStack_68;
  puVar19 = auStack_60;
  puVar20 = &uStack_57;
  puVar23 = &uStack_56;
  puVar18 = &uStack_55;
  puVar26 = &uStack_53;
  local_2f8 = auStack_52;
  local_2f4 = auStack_50;
  uStack_2e9 = local_e9;
  if (cVar7 == eq) {
  }
  else {
    cVar7 = __cmpxf2(local_f8,local_f4);
    if (cVar7 == eq) {
    }
    else {
                    /* Unresolved local var: bool recalc@[???] */
      uVar17 = (ulonglong)in_stack_0000001c;
      bVar3 = rhs_real == (compiler_rt_f80__struct_2_Abi *)0x0;
      bVar4 = (~(uint)rhs_imag & 0x7fff) == 0;
      bVar2 = lhs_imag == (compiler_rt_f80__struct_2_Abi *)0x80000000;
      bVar5 = (~in_stack_00000022 & 0x7fff) != 0;
      bVar1 = ((!bVar3 || !bVar4) || !bVar2) &&
              ((in_stack_0000001c != 0 || bVar5) ||
              in_stack_00000018 != (compiler_rt_f80__struct_2_Abi *)0x80000000);
      bVar27 = bVar1 << 1;
      if (bVar1) {
        uVar15 = ZEXT48(in_stack_00000040);
        uVar24 = ZEXT48(in_stack_00000044);
        local_2c8 = rhs_real;
        local_2bc = lhs_imag;
        local_16c = uVar21;
      }
      else {
        uVar15 = ZEXT48(in_stack_00000040);
        bVar1 = (!bVar3 || !bVar4) || !bVar2;
        uVar24 = ZEXT48(in_stack_00000044);
        uVar17 = 0;
        local_2bc = (compiler_rt_f80__struct_2_Abi *)0x80000000;
        if (bVar1) {
          local_2bc = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
        local_104 = 0x3fff;
        if (bVar1) {
          local_104 = 0;
        }
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
        bVar1 = ((in_stack_0000001c != 0 || bVar5) ||
                in_stack_00000018 != (compiler_rt_f80__struct_2_Abi *)0x80000000) &&
                !(bool)(~((bVar3 && bVar4) && bVar2) & 1);
        local_104 = local_104 |
                    (int)((int)rhs_imag << 0x10 | (uint)rhs_imag >> 0x10) >> 0x1f & 0x8000U;
        in_stack_00000018 = (compiler_rt_f80__struct_2_Abi *)0x80000000;
        local_fc = 0;
        local_100 = 0;
        local_108 = 0;
        local_10c = 0;
        local_110 = 0;
        local_114 = 0;
        local_118 = 0;
        if (bVar1) {
          in_stack_00000018 = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
        local_124 = 0x3fff;
        if (bVar1) {
          local_124 = 0;
        }
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
        local_11c = 0;
        local_124 = local_124 | (int)((uint)in_stack_00000022 << 0x10) >> 0x1f & 0x8000U;
        local_120 = 0;
        local_128 = 0;
        local_12c = 0;
        local_130 = 0;
        local_134 = 0;
        local_138 = 0;
        cVar7 = __cmpxf2(in_stack_00000040,in_stack_00000044);
        if (cVar7 != eq) {
          uVar24 = 0;
          uVar15 = 0;
          uVar25 = uVar25 & 0xffff8000;
        }
        cVar7 = __cmpxf2(in_stack_00000068,in_stack_0000006c);
        if (cVar7 != eq) {
          local_318 = (compiler_rt_f80__struct_2_Abi *)0x0;
          local_31c = (compiler_rt_f80__struct_2_Abi *)0x0;
          uVar21 = uVar21 & 0xffff8000;
        }
        local_2c8 = (compiler_rt_f80__struct_2_Abi *)0x0;
        local_16c = uVar21;
      }
                    /* Unresolved local var: u80 remove_sign@[???] */
      local_13c = 0;
      local_140 = 0;
      local_144 = 0;
      local_148 = 0;
      local_150 = 0;
      local_154 = 0;
      local_158 = 0;
      local_15c = 0;
      local_160 = 0;
      local_164 = 0;
      local_168 = 0;
      local_170 = 0;
      local_174 = 0;
      uVar8 = uVar24 | (ulonglong)uVar25 & 0x7fff ^ 0x7fff | uVar15 ^ 0xffffffff80000000;
      local_178 = 0;
      uVar21 = local_16c & 0x7fff ^ 0x7fff;
      local_14c = uVar25;
      if ((uVar8 == 0) ||
         ((local_318 == (compiler_rt_f80__struct_2_Abi *)0x0 && uVar21 == 0) &&
          ((uint)local_31c ^ 0x80000000) == 0)) {
        bVar1 = (int)uVar8 == 0;
        bVar2 = !bVar1;
        uVar15 = 0xffffffff80000000;
        if (bVar2) {
          uVar15 = 0;
        }
        local_204 = 0x3fff;
        if (bVar2) {
          local_204 = 0;
        }
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
        bVar1 = ((local_318 != (compiler_rt_f80__struct_2_Abi *)0x0 || uVar21 != 0) ||
                ((uint)local_31c ^ 0x80000000) != 0) && !(bool)(~bVar1 & 1);
        local_204 = local_204 | (int)(uVar25 << 0x10) >> 0x1f & 0x8000U;
        local_1fc = 0;
        local_200 = 0;
        local_208 = 0;
        local_20c = 0;
        local_210 = 0;
        local_214 = 0;
        local_218 = 0;
        local_31c = (compiler_rt_f80__struct_2_Abi *)0x80000000;
        if (bVar1) {
          local_31c = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
        local_224 = 0x3fff;
        if (bVar1) {
          local_224 = 0;
        }
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
        local_224 = local_224 | (int)(local_16c << 0x10) >> 0x1f & 0x8000U;
        local_21c = 0;
        local_220 = 0;
        local_228 = 0;
        local_22c = 0;
        local_230 = 0;
        local_234 = 0;
        local_238 = 0;
        cVar7 = __cmpxf2(local_2bc,local_2c8);
        if (cVar7 != eq) {
          local_2bc = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
        cVar7 = __cmpxf2(in_stack_00000018,(compiler_rt_f80__struct_2_Abi *)uVar17);
        if (cVar7 != eq) {
          in_stack_00000018 = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
      }
      else if ((bool)(bVar27 >> 1 & 1)) {
                    /* Unresolved local var: u80 remove_sign@[???] */
        local_17c = 0;
        local_180 = 0;
        local_184 = 0;
        local_188 = 0;
        local_190 = 0;
        local_194 = 0;
        local_198 = 0;
        if ((local_a4 != 0 || (local_a0 & 0x7fff) != 0x7fff) ||
            ZEXT48(local_a8) != 0xffffffff80000000) {
                    /* Unresolved local var: u80 remove_sign@[???] */
          local_19c = 0;
          local_1a0 = 0;
          local_1a4 = 0;
          local_1a8 = 0;
          local_1b0 = 0;
          local_1b4 = 0;
          local_1b8 = 0;
          local_1ac = uVar22;
          if ((local_b8.mantissa._4_4_ != 0 || (uVar22 & 0x7fff) != 0x7fff) ||
              (ulonglong)local_b8.mantissa._0_4_ != 0xffffffff80000000) {
                    /* Unresolved local var: u80 remove_sign@[???] */
            local_1bc = 0;
            local_1c0 = 0;
            local_1c4 = 0;
            local_1c8 = 0;
            local_1d0 = 0;
            local_1d4 = 0;
            local_1d8 = 0;
            local_1cc = uVar6;
            if ((local_c4 != 0 || (uVar6 & 0x7fff) != 0x7fff) ||
                ZEXT48(local_c8) != 0xffffffff80000000) {
                    /* Unresolved local var: u80 remove_sign@[???] */
              local_1dc = 0;
              local_1e0 = 0;
              local_1e4 = 0;
              local_1e8 = 0;
              local_1f0 = 0;
              local_1f4 = 0;
              local_1f8 = 0;
              local_1ec = (uint)local_d8.exponent;
              if ((local_d8.mantissa._4_4_ != 0 || (local_d8.exponent & 0x7fff) != 0x7fff) ||
                  (ulonglong)local_d8.mantissa._0_4_ != 0xffffffff80000000) goto LAB_0006d268;
            }
          }
        }
        local_18c = (uint)local_a0;
        cVar7 = __cmpxf2(local_2bc,local_2c8);
        if (cVar7 != eq) {
          local_2bc = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
        cVar7 = __cmpxf2(in_stack_00000018,(compiler_rt_f80__struct_2_Abi *)uVar17);
        if (cVar7 != eq) {
          in_stack_00000018 = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
        cVar7 = __cmpxf2((compiler_rt_f80__struct_2_Abi *)uVar15,
                         (compiler_rt_f80__struct_2_Abi *)uVar24);
        if (cVar7 != eq) {
          uVar15 = 0;
        }
        uVar17 = ZEXT48(local_318);
        cVar7 = __cmpxf2(local_31c,local_318);
        if (cVar7 != eq) {
          local_31c = (compiler_rt_f80__struct_2_Abi *)0x0;
        }
      }
      else {
        uVar17 = uVar8;
      }
      a = (compiler_rt_f80__struct_2_Abi *)uVar17;
      __mulxf3((compiler_rt_f80__struct_2_Abi *)local_248,a,local_2bc);
      __mulxf3((compiler_rt_f80__struct_2_Abi *)local_258,a,in_stack_00000018);
      __subxf3((compiler_rt_f80__struct_2_Abi *)local_268,
               (compiler_rt_f80__struct_2_Abi *)local_258._4_4_,local_248[0]);
      __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_278,local_268[0],
               (compiler_rt_f80__struct_2_Abi *)0x80000000);
      uStack_2c9 = local_26a;
      uStack_2cd = local_26b;
      uStack_2d1 = local_26c;
      uStack_2d5 = local_26d;
      uStack_2d9 = local_26e;
      uStack_2e6 = local_270;
      local_2e4 = local_274;
      local_2e0 = local_278;
      __mulxf3((compiler_rt_f80__struct_2_Abi *)local_288,local_31c,local_2bc);
      __mulxf3((compiler_rt_f80__struct_2_Abi *)local_298,(compiler_rt_f80__struct_2_Abi *)uVar15,
               in_stack_00000018);
      __addxf3((compiler_rt_f80__struct_2_Abi *)local_2a8,
               (compiler_rt_f80__struct_2_Abi *)local_298._4_4_,local_288[0]);
      __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_2b8,local_2a8[0],
               (compiler_rt_f80__struct_2_Abi *)0x80000000);
      puVar16 = &local_97;
      puVar11 = &local_96;
      puVar10 = &local_95;
      puVar9 = &local_94;
      puVar12 = local_93;
      puVar13 = local_93 + 1;
      puVar14 = local_90;
      puVar19 = local_88;
      uStack_2e9 = local_2a9;
      local_2f0 = &uStack_7c;
      local_2f8 = auStack_7a;
      puVar20 = &local_7f;
      puVar23 = &local_7e;
      puVar18 = &local_7d;
      puVar26 = &local_7b;
      local_2f4 = auStack_78;
      local_f4 = local_2b4;
      local_f8 = local_2b8;
      local_d9 = local_269;
      local_f0 = local_2b0;
      local_ee = local_2ae;
      local_ed = local_2ad;
      local_ec = local_2ac;
      local_ea = local_2aa;
      local_eb = local_2ab;
    }
  }
LAB_0006d268:
  *puVar20 = local_d9;
  *local_2f8 = uStack_2d9;
  *puVar26 = uStack_2d5;
  *puVar19 = local_f8;
  *local_2f4 = uStack_2e6;
  puVar19[1] = local_f4;
  *local_2f0 = uStack_2d1;
  *puVar14 = local_f0;
  *puVar18 = uStack_2cd;
  *puVar13 = local_ee;
  *puVar23 = uStack_2c9;
  *puVar12 = local_ed;
  *puVar16 = uStack_2e9;
  *puVar9 = local_ec;
  *puVar10 = local_eb;
  *puVar11 = local_ea;
  *(compiler_rt_f80__struct_2_Abi **)((int)&(__return_storage_ptr__->imag).mantissa + 4) = local_f4;
  *(compiler_rt_f80__struct_2_Abi **)&(__return_storage_ptr__->imag).mantissa = local_f8;
  *(compiler_rt_f80__struct_2_Abi **)((int)&(__return_storage_ptr__->real).mantissa + 4) = local_2e4
  ;
  (__return_storage_ptr__->imag).exponent = local_f0;
  *(compiler_rt_f80__struct_2_Abi **)&(__return_storage_ptr__->real).mantissa = local_2e0;
  (__return_storage_ptr__->real).exponent = uStack_2e6;
  return __return_storage_ptr__;
}

