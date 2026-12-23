
float16 * __cdecl
fma_f128(float16 *__return_storage_ptr__,float16 param_1,float16 param_2,float16 param_3)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar49 [16];
  undefined1 auVar50 [16];
  undefined1 auVar51 [16];
  undefined1 auVar52 [16];
  undefined1 auVar53 [16];
  undefined1 auVar54 [16];
  undefined1 auVar55 [16];
  undefined1 auVar56 [16];
  undefined1 auVar57 [16];
  undefined1 auVar58 [16];
  undefined1 auVar59 [16];
  undefined1 auVar60 [16];
  undefined1 auVar61 [16];
  undefined1 auVar62 [16];
  undefined1 auVar63 [16];
  undefined1 auVar64 [16];
  undefined1 auVar65 [16];
  undefined1 auVar66 [16];
  undefined1 auVar67 [16];
  undefined1 auVar68 [16];
  undefined1 auVar69 [16];
  undefined1 auVar70 [16];
  undefined1 auVar71 [16];
  undefined1 auVar72 [16];
  byte bVar73;
  compiler_rt_comparef_Order cVar74;
  uint uVar75;
  int iVar76;
  uint uVar77;
  uint uVar78;
  uint uVar79;
  ushort uVar80;
  float16 *in_ECX;
  uint uVar81;
  uint in_EDX;
  uint uVar82;
  int iVar83;
  uint uVar84;
  uint in_stack_00000008;
  undefined4 in_stack_fffffcb8;
  undefined4 in_stack_fffffcbc;
  undefined4 uVar85;
  undefined4 uVar86;
  int iVar87;
  uint local_318;
  uint local_314;
  float16 *local_310;
  uint local_30c;
  int local_304;
  float16 *local_2fc;
  uint local_2f4;
  uint local_2f0;
  undefined4 local_2d4;
  undefined4 local_2c0;
  undefined4 local_2bc;
  uint local_2b8;
  uint local_2b0;
  float16 *local_2ac;
  uint local_2a8;
  uint local_2a4;
  undefined4 local_2a0;
  undefined4 local_29c;
  undefined4 local_298;
  undefined4 local_294;
  uint local_290;
  float16 *local_28c;
  uint local_288;
  uint local_284;
  uint local_280;
  float16 *local_27c;
  uint local_278;
  uint local_274;
  undefined4 local_270;
  undefined4 local_26c;
  undefined1 local_260 [12];
  undefined4 local_254;
  undefined1 local_250 [12];
  undefined4 local_244;
  undefined4 local_240;
  undefined4 local_23c;
  undefined4 local_238;
  undefined4 local_234;
  undefined4 local_230;
  undefined4 local_22c;
  int local_228;
  undefined4 local_220;
  undefined4 local_21c;
  undefined4 local_210;
  undefined4 local_20c;
  undefined4 local_200;
  undefined4 local_1fc;
  undefined4 local_1f8;
  undefined4 local_1f4;
  uint local_1f0;
  float16 *local_1ec;
  uint local_1e8;
  uint local_1e4;
  undefined4 local_1e0;
  float16 *local_1dc;
  undefined4 local_1d8;
  undefined4 local_1d4;
  undefined4 local_1d0;
  undefined4 local_1cc;
  undefined4 local_1c0;
  undefined4 local_1bc;
  undefined4 local_1b0;
  undefined4 local_1ac;
  undefined4 local_1a8;
  undefined4 local_1a4;
  undefined4 local_1a0;
  undefined4 local_19c;
  undefined4 local_198;
  undefined4 local_194;
  undefined4 local_190;
  undefined4 local_18c;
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
  undefined4 local_150;
  undefined4 local_14c;
  undefined4 local_140;
  undefined4 local_13c;
  undefined4 local_130;
  undefined4 local_12c;
  undefined4 local_120;
  undefined4 local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined4 local_c8;
  uint local_c4;
  uint local_c0;
  float16 *local_bc;
  uint local_b8;
  uint local_b4;
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 local_a8;
  undefined4 local_a4;
  undefined4 local_a0;
  undefined4 uStack_9c;
  undefined4 uStack_98;
  undefined4 uStack_94;
  uint local_90;
  float16 *local_8c;
  uint local_88 [15];
  float16 *local_4c;
  uint local_48 [5];
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  
  local_318 = param_1._4_4_;
  local_310 = __return_storage_ptr__;
  local_2fc = param_2._8_4_;
  local_30c = param_1._12_4_;
  if ((0x7ffeffff < (param_1._0_4_ & 0x7fffffff)) ||
     (local_2f0 = param_1._8_4_, 0x7ffeffff < (param_2._0_4_ & 0x7fffffff))) {
    auVar8._4_4_ = in_stack_fffffcbc;
    auVar8._0_4_ = in_stack_fffffcb8;
    auVar8._8_4_ = in_EDX;
    auVar8._12_4_ = __return_storage_ptr__;
    auVar43._4_4_ = param_1._0_4_;
    auVar43._0_4_ = in_stack_00000008;
    auVar43._8_4_ = param_1._4_4_;
    auVar43._12_4_ = param_1._8_4_;
    __multf3((float16 *)&local_b0,(float16)auVar8,(float16)auVar43);
    auVar9._4_4_ = in_stack_fffffcbc;
    auVar9._0_4_ = in_stack_fffffcb8;
    auVar9._8_4_ = local_b0;
    auVar9._12_4_ = local_ac;
    auVar44._4_4_ = local_a4;
    auVar44._0_4_ = local_a8;
    auVar44._8_4_ = param_2._4_4_;
    auVar44._12_4_ = param_2._8_4_;
    __addtf3((float16 *)&local_c0,(float16)auVar9,(float16)auVar44);
    local_2a8 = local_b8;
    local_2b0 = local_c0;
    local_2ac = local_bc;
    local_2a4 = local_b4;
    goto LAB_0041a2ad;
  }
  if (0x7ffeffff < (param_3._0_4_ & 0x7fffffff)) {
    local_2a8 = param_2._12_4_;
    local_2b0 = param_2._4_4_;
    local_2ac = param_2._8_4_;
    local_2a4 = param_3._0_4_;
    goto LAB_0041a2ad;
  }
  local_2f4 = in_stack_00000008;
  auVar2._4_4_ = __return_storage_ptr__;
  auVar2._0_4_ = in_EDX;
  auVar2._8_4_ = in_stack_00000008;
  auVar2._12_4_ = param_1._0_4_;
  uVar79 = in_stack_00000008;
  uVar78 = param_1._0_4_;
  cVar74 = __cmptf2((float16)auVar2,(float16)ZEXT816(0));
  if (cVar74 != eq) {
    auVar3._12_4_ = param_2._0_4_;
    auVar3._0_12_ = SUB1612((undefined1  [16])param_1 >> 0x20,0);
    uVar79 = param_1._12_4_;
    uVar78 = param_2._0_4_;
    cVar74 = __cmptf2((float16)auVar3,(float16)ZEXT816(0));
    if (cVar74 != eq) {
      iVar87 = 0;
      uVar86 = 0;
      uVar85 = 0;
      auVar4._12_4_ = param_3._0_4_;
      auVar4._0_12_ = SUB1612((undefined1  [16])param_2 >> 0x20,0);
      uVar79 = param_2._12_4_;
      uVar78 = param_3._0_4_;
      cVar74 = __cmptf2((float16)auVar4,(float16)ZEXT816(0));
      if (cVar74 == eq) {
        auVar10._4_4_ = uVar78;
        auVar10._0_4_ = uVar79;
        auVar10._8_4_ = in_EDX;
        auVar10._12_4_ = __return_storage_ptr__;
        auVar45._4_4_ = param_1._0_4_;
        auVar45._0_4_ = in_stack_00000008;
        auVar45._8_4_ = param_1._4_4_;
        auVar45._12_4_ = param_1._8_4_;
        __multf3((float16 *)&local_290,(float16)auVar10,(float16)auVar45);
        local_2a8 = local_288;
        local_2b0 = local_290;
        local_2ac = local_28c;
        local_2a4 = local_284;
        goto LAB_0041a2ad;
      }
      local_314 = in_EDX;
      if ((~(param_1._0_4_ >> 0x10) & 0x7fff) == 0) {
        local_304 = 0;
      }
      else {
        uVar82 = param_1._0_4_ >> 0x10 & 0x7fff;
        if (uVar82 == 0) {
          if (((param_1._0_4_ & 0xffff) == 0 && __return_storage_ptr__ == (float16 *)0x0) &&
              (in_EDX == 0 && in_stack_00000008 == 0)) {
            local_304 = 0;
          }
          else {
            uVar75 = param_1._0_4_ << 0x10 | in_stack_00000008 >> 0x10;
            uVar81 = in_stack_00000008 << 0x10 | (uint)__return_storage_ptr__ >> 0x10;
            uVar82 = 0x1f;
            if (uVar75 != 0) {
              for (; uVar75 >> uVar82 == 0; uVar82 = uVar82 - 1) {
              }
            }
            uVar77 = 0x1f;
            if (uVar81 != 0) {
              for (; uVar81 >> uVar77 == 0; uVar77 = uVar77 - 1) {
              }
            }
            local_48[0] = in_stack_00000008;
            local_4c = __return_storage_ptr__;
            uVar77 = uVar77 ^ 0x1f | 0x20;
            if (uVar75 != 0) {
              uVar77 = uVar82 ^ 0x1f;
            }
            local_48[1] = param_1._0_4_;
            uVar84 = (int)__return_storage_ptr__ << 0x10 | in_EDX >> 0x10;
            uVar82 = 0x1f;
            if (in_EDX << 0x10 != 0) {
              for (; (in_EDX << 0x10) >> uVar82 == 0; uVar82 = uVar82 - 1) {
              }
            }
            uVar1 = 0x1f;
            if (uVar84 != 0) {
              for (; uVar84 >> uVar1 == 0; uVar1 = uVar1 - 1) {
              }
            }
            uVar82 = uVar82 ^ 0x1f | 0x20;
            if (uVar84 != 0) {
              uVar82 = uVar1 ^ 0x1f;
            }
            uVar82 = uVar82 | 0x40;
            if (uVar81 != 0 || uVar75 != 0) {
              uVar82 = uVar77;
            }
            local_88[10] = 0;
            local_88[0xb] = 0;
            local_88[0xc] = 0;
            local_88[0xd] = 0;
            uVar80 = CONCAT11((char)uVar82,(char)uVar82 + '\x01') & 0x7fff;
            bVar73 = (byte)uVar80;
            iVar76 = (int)(char)-(bVar73 >> 3 & 0xc);
            uVar75 = *(uint *)((int)local_88 + iVar76 + 0x3c);
            local_2f4 = *(uint *)((int)local_48 + iVar76) << (bVar73 & 0x1f) |
                        uVar75 >> 0x20 - (bVar73 & 0x1f);
            uVar81 = *(uint *)((int)local_88 + iVar76 + 0x38);
            uVar77 = (*(int *)((int)local_48 + iVar76 + 4) << (bVar73 & 0x1f) |
                     *(uint *)((int)local_48 + iVar76) >> 0x20 - (bVar73 & 0x1f)) & 0xffff;
            local_314 = uVar81 << (bVar73 & 0x1f);
            local_310 = (float16 *)(uVar75 << (bVar73 & 0x1f) | uVar81 >> 0x20 - (bVar73 & 0x1f));
            if (0x6e < (byte)(uVar80 >> 8)) {
              local_2f4 = 0;
              local_310 = (float16 *)0x0;
              uVar77 = 0;
              local_314 = 0;
            }
            param_1._0_4_ = (param_1._0_4_ & 0x80000000) + 0x3ffe0000 + uVar77;
            local_304 = -0x3ffe - uVar82;
          }
        }
        else {
          local_304 = uVar82 - 0x3ffe;
          param_1._0_4_ = param_1._0_4_ & 0x8000ffff | 0x3ffe0000;
        }
      }
      if ((~(param_2._0_4_ >> 0x10) & 0x7fff) == 0) {
LAB_0041a6ab:
        iVar76 = 0;
      }
      else {
        uVar82 = param_2._0_4_ >> 0x10 & 0x7fff;
        if (uVar82 == 0) {
          if (((param_2._0_4_ & 0xffff) == 0 && param_1._8_4_ == 0) &&
              (param_1._4_4_ == 0 && param_1._12_4_ == 0)) goto LAB_0041a6ab;
          uVar75 = param_2._0_4_ << 0x10 | param_1._12_4_ >> 0x10;
          local_88[8] = param_1._12_4_;
          uVar81 = param_1._12_4_ << 0x10 | param_1._8_4_ >> 0x10;
          uVar82 = 0x1f;
          if (uVar75 != 0) {
            for (; uVar75 >> uVar82 == 0; uVar82 = uVar82 - 1) {
            }
          }
          uVar77 = 0x1f;
          if (uVar81 != 0) {
            for (; uVar81 >> uVar77 == 0; uVar77 = uVar77 - 1) {
            }
          }
          local_88[7] = param_1._8_4_;
          uVar77 = uVar77 ^ 0x1f | 0x20;
          if (uVar75 != 0) {
            uVar77 = uVar82 ^ 0x1f;
          }
          uVar84 = param_1._8_4_ << 0x10 | param_1._4_4_ >> 0x10;
          local_88[6] = param_1._4_4_;
          uVar82 = 0x1f;
          if (param_1._4_4_ << 0x10 != 0) {
            for (; (param_1._4_4_ << 0x10) >> uVar82 == 0; uVar82 = uVar82 - 1) {
            }
          }
          uVar1 = 0x1f;
          if (uVar84 != 0) {
            for (; uVar84 >> uVar1 == 0; uVar1 = uVar1 - 1) {
            }
          }
          uVar82 = uVar82 ^ 0x1f | 0x20;
          if (uVar84 != 0) {
            uVar82 = uVar1 ^ 0x1f;
          }
          local_88[9] = param_2._0_4_;
          uVar82 = uVar82 | 0x40;
          if (uVar81 != 0 || uVar75 != 0) {
            uVar82 = uVar77;
          }
          local_88[2] = 0;
          local_88[3] = 0;
          local_88[4] = 0;
          local_88[5] = 0;
          uVar80 = CONCAT11((char)uVar82,(char)uVar82 + '\x01') & 0x7fff;
          bVar73 = (byte)uVar80;
          iVar76 = (int)(char)-(bVar73 >> 3 & 0xc);
          uVar75 = *(uint *)((int)local_88 + iVar76 + 0x1c);
          uVar81 = *(uint *)((int)local_88 + iVar76 + 0x20);
          local_30c = uVar81 << (bVar73 & 0x1f) | uVar75 >> 0x20 - (bVar73 & 0x1f);
          uVar77 = *(uint *)((int)local_88 + iVar76 + 0x18);
          local_318 = uVar77 << (bVar73 & 0x1f);
          local_2f0 = uVar75 << (bVar73 & 0x1f) | uVar77 >> 0x20 - (bVar73 & 0x1f);
          uVar75 = (*(int *)((int)local_88 + iVar76 + 0x24) << (bVar73 & 0x1f) |
                   uVar81 >> 0x20 - (bVar73 & 0x1f)) & 0xffff;
          if (0x6e < (byte)(uVar80 >> 8)) {
            local_30c = 0;
            local_318 = 0;
            local_2f0 = 0;
            uVar75 = 0;
          }
          param_2._0_4_ = (param_2._0_4_ & 0x80000000) + 0x3ffe0000 + uVar75;
          iVar76 = -0x3ffe - uVar82;
        }
        else {
          iVar76 = uVar82 - 0x3ffe;
          param_2._0_4_ = param_2._0_4_ & 0x8000ffff | 0x3ffe0000;
        }
      }
      if ((~(param_3._0_4_ >> 0x10) & 0x7fff) == 0) {
LAB_0041a833:
        iVar83 = 0;
      }
      else {
        uVar82 = param_3._0_4_ >> 0x10 & 0x7fff;
        if (uVar82 == 0) {
          if (((param_3._0_4_ & 0xffff) == 0 && param_2._8_4_ == (float16 *)0x0) &&
              (param_2._4_4_ == 0 && param_2._12_4_ == 0)) goto LAB_0041a833;
          uVar75 = param_3._0_4_ << 0x10 | param_2._12_4_ >> 0x10;
          local_88[0] = param_2._12_4_;
          uVar81 = param_2._12_4_ << 0x10 | (uint)param_2._8_4_ >> 0x10;
          uVar82 = 0x1f;
          if (uVar75 != 0) {
            for (; uVar75 >> uVar82 == 0; uVar82 = uVar82 - 1) {
            }
          }
          local_8c = param_2._8_4_;
          local_90 = param_2._4_4_;
          uVar77 = 0x1f;
          if (uVar81 != 0) {
            for (; uVar81 >> uVar77 == 0; uVar77 = uVar77 - 1) {
            }
          }
          uVar77 = uVar77 ^ 0x1f | 0x20;
          if (uVar75 != 0) {
            uVar77 = uVar82 ^ 0x1f;
          }
          uVar84 = (int)param_2._8_4_ << 0x10 | param_2._4_4_ >> 0x10;
          uVar82 = 0x1f;
          if (param_2._4_4_ << 0x10 != 0) {
            for (; (param_2._4_4_ << 0x10) >> uVar82 == 0; uVar82 = uVar82 - 1) {
            }
          }
          uVar1 = 0x1f;
          if (uVar84 != 0) {
            for (; uVar84 >> uVar1 == 0; uVar1 = uVar1 - 1) {
            }
          }
          uVar82 = uVar82 ^ 0x1f | 0x20;
          if (uVar84 != 0) {
            uVar82 = uVar1 ^ 0x1f;
          }
          local_88[1] = param_3._0_4_;
          uVar82 = uVar82 | 0x40;
          if (uVar81 != 0 || uVar75 != 0) {
            uVar82 = uVar77;
          }
          local_a0 = 0;
          uStack_9c = 0;
          uStack_98 = 0;
          uStack_94 = 0;
          uVar80 = CONCAT11((char)uVar82,(char)uVar82 + '\x01') & 0x7fff;
          bVar73 = (byte)uVar80;
          iVar83 = (int)(char)-(bVar73 >> 3 & 0xc);
          local_2fc = (float16 *)
                      (*(int *)((int)local_88 + iVar83 + -4) << (bVar73 & 0x1f) |
                      *(uint *)((int)local_88 + iVar83 + -8) >> 0x20 - (bVar73 & 0x1f));
          uVar75 = (*(int *)((int)local_88 + iVar83 + 4) << (bVar73 & 0x1f) |
                   *(uint *)((int)local_88 + iVar83) >> 0x20 - (bVar73 & 0x1f)) & 0xffff;
          if (0x6e < (byte)(uVar80 >> 8)) {
            local_2fc = (float16 *)0x0;
            uVar75 = 0;
          }
          param_3._0_4_ = (param_3._0_4_ & 0x80000000) + 0x3ffe0000 + uVar75;
          iVar83 = -0x3ffe - uVar82;
        }
        else {
          iVar83 = uVar82 - 0x3ffe;
          param_3._0_4_ = param_3._0_4_ & 0x8000ffff | 0x3ffe0000;
        }
      }
      iVar76 = iVar76 + local_304;
      if (iVar76 - iVar83 < 0xe3) {
        uVar78 = -(iVar76 - iVar83);
        auVar11._4_4_ = uVar78;
        auVar11._0_4_ = param_3._0_4_;
        auVar11._8_4_ = uVar85;
        auVar11._12_4_ = uVar86;
        ldexp__func_50(local_2fc,(float16)auVar11,iVar87);
        local_2b8 = local_c4;
        local_2d4 = local_c8;
        local_2bc = local_d0;
        local_2c0 = local_cc;
        uVar79 = param_3._0_4_;
      }
      else {
        local_2bc = 0;
        local_2c0 = 0;
        local_2d4 = 0;
        local_2b8 = param_3._0_4_ & 0x80000000 | 0x10000;
      }
      auVar12._4_4_ = uVar78;
      auVar12._0_4_ = uVar79;
      auVar12._8_4_ = local_314;
      auVar12._12_4_ = local_310;
      auVar46._4_4_ = param_1._0_4_;
      auVar46._0_4_ = local_2f4;
      auVar46._8_4_ = 0;
      auVar46._12_4_ = 0x800000;
      __multf3((float16 *)&local_e0,(float16)auVar12,(float16)auVar46);
      auVar13._4_4_ = uVar78;
      auVar13._0_4_ = uVar79;
      auVar13._8_4_ = local_314;
      auVar13._12_4_ = local_310;
      auVar47._4_4_ = param_1._0_4_;
      auVar47._0_4_ = local_2f4;
      auVar47._8_4_ = local_e0;
      auVar47._12_4_ = local_dc;
      __subtf3((float16 *)&local_f0,(float16)auVar13,(float16)auVar47);
      auVar14._4_4_ = uVar78;
      auVar14._0_4_ = uVar79;
      auVar14._8_4_ = local_e0;
      auVar14._12_4_ = local_dc;
      auVar48._4_4_ = local_d4;
      auVar48._0_4_ = local_d8;
      auVar48._8_4_ = local_f0;
      auVar48._12_4_ = local_ec;
      __addtf3((float16 *)&local_100,(float16)auVar14,(float16)auVar48);
      auVar15._4_4_ = uVar78;
      auVar15._0_4_ = uVar79;
      auVar15._8_4_ = local_314;
      auVar15._12_4_ = local_310;
      auVar49._4_4_ = param_1._0_4_;
      auVar49._0_4_ = local_2f4;
      auVar49._8_4_ = local_100;
      auVar49._12_4_ = local_fc;
      __subtf3((float16 *)&local_110,(float16)auVar15,(float16)auVar49);
      auVar16._4_4_ = uVar78;
      auVar16._0_4_ = uVar79;
      auVar16._8_4_ = local_318;
      auVar16._12_4_ = local_2f0;
      auVar50._4_4_ = param_2._0_4_;
      auVar50._0_4_ = local_30c;
      auVar50._8_4_ = 0;
      auVar50._12_4_ = 0x800000;
      __multf3((float16 *)&local_120,(float16)auVar16,(float16)auVar50);
      auVar17._4_4_ = uVar78;
      auVar17._0_4_ = uVar79;
      auVar17._8_4_ = local_318;
      auVar17._12_4_ = local_2f0;
      auVar51._4_4_ = param_2._0_4_;
      auVar51._0_4_ = local_30c;
      auVar51._8_4_ = local_120;
      auVar51._12_4_ = local_11c;
      __subtf3((float16 *)&local_130,(float16)auVar17,(float16)auVar51);
      auVar18._4_4_ = uVar78;
      auVar18._0_4_ = uVar79;
      auVar18._8_4_ = local_120;
      auVar18._12_4_ = local_11c;
      auVar52._4_4_ = local_114;
      auVar52._0_4_ = local_118;
      auVar52._8_4_ = local_130;
      auVar52._12_4_ = local_12c;
      __addtf3((float16 *)&local_140,(float16)auVar18,(float16)auVar52);
      auVar19._4_4_ = uVar78;
      auVar19._0_4_ = uVar79;
      auVar19._8_4_ = local_318;
      auVar19._12_4_ = local_2f0;
      auVar53._4_4_ = param_2._0_4_;
      auVar53._0_4_ = local_30c;
      auVar53._8_4_ = local_140;
      auVar53._12_4_ = local_13c;
      __subtf3((float16 *)&local_150,(float16)auVar19,(float16)auVar53);
      auVar20._4_4_ = uVar78;
      auVar20._0_4_ = uVar79;
      auVar20._8_4_ = local_100;
      auVar20._12_4_ = local_fc;
      auVar54._4_4_ = local_f4;
      auVar54._0_4_ = local_f8;
      auVar54._8_4_ = local_140;
      auVar54._12_4_ = local_13c;
      __multf3((float16 *)&local_180,(float16)auVar20,(float16)auVar54);
      auVar21._4_4_ = uVar78;
      auVar21._0_4_ = uVar79;
      auVar21._8_4_ = local_100;
      auVar21._12_4_ = local_fc;
      auVar55._4_4_ = local_f4;
      auVar55._0_4_ = local_f8;
      auVar55._8_4_ = local_150;
      auVar55._12_4_ = local_14c;
      __multf3((float16 *)&local_160,(float16)auVar21,(float16)auVar55);
      auVar22._4_4_ = uVar78;
      auVar22._0_4_ = uVar79;
      auVar22._8_4_ = local_110;
      auVar22._12_4_ = local_10c;
      auVar56._4_4_ = local_104;
      auVar56._0_4_ = local_108;
      auVar56._8_4_ = local_140;
      auVar56._12_4_ = local_13c;
      __multf3((float16 *)&local_190,(float16)auVar22,(float16)auVar56);
      auVar23._4_4_ = uVar78;
      auVar23._0_4_ = uVar79;
      auVar23._8_4_ = local_190;
      auVar23._12_4_ = local_18c;
      auVar57._4_4_ = local_184;
      auVar57._0_4_ = local_188;
      auVar57._8_4_ = local_160;
      auVar57._12_4_ = local_15c;
      __addtf3((float16 *)&local_1a0,(float16)auVar23,(float16)auVar57);
      auVar24._4_4_ = uVar78;
      auVar24._0_4_ = uVar79;
      auVar24._8_4_ = local_180;
      auVar24._12_4_ = local_17c;
      auVar58._4_4_ = local_174;
      auVar58._0_4_ = local_178;
      auVar58._8_4_ = local_1a0;
      auVar58._12_4_ = local_19c;
      __addtf3((float16 *)&local_1b0,(float16)auVar24,(float16)auVar58);
      auVar25._4_4_ = uVar78;
      auVar25._0_4_ = uVar79;
      auVar25._8_4_ = local_180;
      auVar25._12_4_ = local_17c;
      auVar59._4_4_ = local_174;
      auVar59._0_4_ = local_178;
      auVar59._8_4_ = local_1b0;
      auVar59._12_4_ = local_1ac;
      __subtf3((float16 *)&local_1c0,(float16)auVar25,(float16)auVar59);
      auVar26._4_4_ = uVar78;
      auVar26._0_4_ = uVar79;
      auVar26._8_4_ = local_1a0;
      auVar26._12_4_ = local_19c;
      auVar60._4_4_ = local_194;
      auVar60._0_4_ = local_198;
      auVar60._8_4_ = local_1c0;
      auVar60._12_4_ = local_1bc;
      __addtf3((float16 *)&local_1d0,(float16)auVar26,(float16)auVar60);
      auVar27._4_4_ = uVar78;
      auVar27._0_4_ = uVar79;
      auVar27._8_4_ = local_110;
      auVar27._12_4_ = local_10c;
      auVar61._4_4_ = local_104;
      auVar61._0_4_ = local_108;
      auVar61._8_4_ = local_150;
      auVar61._12_4_ = local_14c;
      __multf3((float16 *)&local_170,(float16)auVar27,(float16)auVar61);
      auVar28._4_4_ = uVar78;
      auVar28._0_4_ = uVar79;
      auVar28._8_4_ = local_170;
      auVar28._12_4_ = local_16c;
      auVar62._4_4_ = local_164;
      auVar62._0_4_ = local_168;
      auVar62._8_4_ = local_1d0;
      auVar62._12_4_ = local_1cc;
      __addtf3((float16 *)&local_1e0,(float16)auVar28,(float16)auVar62);
      auVar29._4_4_ = uVar78;
      auVar29._0_4_ = uVar79;
      auVar29._8_4_ = local_1b0;
      auVar29._12_4_ = local_1ac;
      auVar63._4_4_ = local_1a4;
      auVar63._0_4_ = local_1a8;
      auVar63._8_4_ = local_2bc;
      auVar63._12_4_ = local_2c0;
      __addtf3((float16 *)&local_1f0,(float16)auVar29,(float16)auVar63);
      iVar87 = 0;
      uVar86 = 0;
      uVar85 = 0;
      auVar5._4_4_ = local_1ec;
      auVar5._0_4_ = local_1f0;
      auVar5._8_4_ = local_1e8;
      auVar5._12_4_ = local_1e4;
      uVar79 = local_1e8;
      uVar78 = local_1e4;
      cVar74 = __cmptf2((float16)auVar5,(float16)ZEXT816(0));
      if (cVar74 != eq) {
        auVar32._4_4_ = uVar78;
        auVar32._0_4_ = uVar79;
        auVar32._8_4_ = local_1f0;
        auVar32._12_4_ = local_1ec;
        auVar65._4_4_ = local_1e4;
        auVar65._0_4_ = local_1e8;
        auVar65._8_4_ = local_1b0;
        auVar65._12_4_ = local_1ac;
        __subtf3((float16 *)&local_210,(float16)auVar32,(float16)auVar65);
        auVar33._4_4_ = uVar78;
        auVar33._0_4_ = uVar79;
        auVar33._8_4_ = local_2bc;
        auVar33._12_4_ = local_2c0;
        auVar66._4_4_ = local_2b8;
        auVar66._0_4_ = local_2d4;
        auVar66._8_4_ = local_210;
        auVar66._12_4_ = local_20c;
        __subtf3((float16 *)&local_240,(float16)auVar33,(float16)auVar66);
        auVar34._4_4_ = uVar78;
        auVar34._0_4_ = uVar79;
        auVar34._8_4_ = local_1f0;
        auVar34._12_4_ = local_1ec;
        auVar67._4_4_ = local_1e4;
        auVar67._0_4_ = local_1e8;
        auVar67._8_4_ = local_210;
        auVar67._12_4_ = local_20c;
        __subtf3((float16 *)&local_220,(float16)auVar34,(float16)auVar67);
        auVar35._4_4_ = uVar78;
        auVar35._0_4_ = uVar79;
        auVar35._8_4_ = local_1b0;
        auVar35._12_4_ = local_1ac;
        auVar68._4_4_ = local_1a4;
        auVar68._0_4_ = local_1a8;
        auVar68._8_4_ = local_220;
        auVar68._12_4_ = local_21c;
        __subtf3((float16 *)&local_230,(float16)auVar35,(float16)auVar68);
        auVar36._4_4_ = uVar78;
        auVar36._0_4_ = uVar79;
        auVar36._8_4_ = local_240;
        auVar36._12_4_ = local_23c;
        auVar69._4_4_ = local_234;
        auVar69._0_4_ = local_238;
        auVar69._8_4_ = local_230;
        auVar69._12_4_ = local_22c;
        __addtf3((float16 *)local_250,(float16)auVar36,(float16)auVar69);
        auVar37._4_4_ = local_1e0;
        auVar37._0_4_ = local_244;
        auVar37._8_4_ = local_1dc;
        auVar37._12_4_ = local_1d8;
        auVar70._4_4_ = local_234;
        auVar70._0_4_ = local_1d4;
        auVar70._8_4_ = local_230;
        auVar70._12_4_ = local_22c;
        add_adjusted128((float16 *)local_250._4_4_,(float16)auVar37,(float16)auVar70);
        uVar79 = local_1e4 & 0x7fffffff;
        uVar78 = uVar79 >> 0x10;
        if (uVar78 == 0x7fff) {
          iVar87 = (0x7fff0000 < uVar79 ||
                   0x7fff0000 - uVar79 <
                   (uint)(local_1e8 != 0 ||
                         -local_1e8 <
                         (uint)(local_1ec != (float16 *)0x0 ||
                               (uint)-(int)local_1ec < (uint)(local_1f0 != 0)))) + 0x7fffffff;
        }
        else if (uVar78 == 0) {
          if ((local_1ec == (float16 *)0x0 && uVar79 == 0) && (local_1f0 == 0 && local_1e8 == 0)) {
            iVar87 = -0x80000000;
          }
          else {
            uVar78 = 0x1f;
            if (local_1e8 != 0) {
              for (; local_1e8 >> uVar78 == 0; uVar78 = uVar78 - 1) {
              }
            }
            uVar82 = 0x1f;
            if (uVar79 != 0) {
              for (; uVar79 >> uVar82 == 0; uVar82 = uVar82 - 1) {
              }
            }
            uVar78 = uVar78 ^ 0x1f | 0x20;
            if (uVar79 != 0) {
              uVar78 = uVar82 ^ 0x1f;
            }
            uVar82 = 0x1f;
            if (local_1f0 != 0) {
              for (; local_1f0 >> uVar82 == 0; uVar82 = uVar82 - 1) {
              }
            }
            uVar75 = 0x1f;
            if (local_1ec != (float16 *)0x0) {
              for (; (uint)local_1ec >> uVar75 == 0; uVar75 = uVar75 - 1) {
              }
            }
            uVar82 = uVar82 ^ 0x1f | 0x20;
            if (local_1ec != (float16 *)0x0) {
              uVar82 = uVar75 ^ 0x1f;
            }
            uVar82 = uVar82 | 0x40;
            if (uVar79 != 0 || local_1e8 != 0) {
              uVar82 = uVar78;
            }
            iVar87 = -0x3fef - uVar82;
          }
        }
        else {
          iVar87 = uVar78 - 0x3fff;
        }
        if (iVar87 + iVar76 < -0x3ffe) {
          auVar40._4_4_ = local_200;
          auVar40._0_4_ = local_1e4;
          auVar40._8_4_ = local_1fc;
          auVar40._12_4_ = local_1f8;
          auVar72._4_4_ = iVar76;
          auVar72._0_4_ = local_1f4;
          auVar72._8_4_ = local_230;
          auVar72._12_4_ = local_22c;
          add_and_denorm128(local_1ec,(float16)auVar40,(float16)auVar72,local_228);
          local_48[2] = local_30;
          local_48[3] = uStack_2c;
          local_48[4] = uStack_28;
          uStack_34 = uStack_24;
        }
        else {
          auVar38._4_4_ = local_1e0;
          auVar38._0_4_ = local_244;
          auVar38._8_4_ = local_1f0;
          auVar38._12_4_ = local_1ec;
          auVar71._4_4_ = local_1e4;
          auVar71._0_4_ = local_1e8;
          auVar71._8_4_ = local_200;
          auVar71._12_4_ = local_1fc;
          __addtf3((float16 *)local_260,(float16)auVar38,(float16)auVar71);
          auVar39._4_4_ = iVar76;
          auVar39._0_4_ = local_254;
          auVar39._8_4_ = local_1f0;
          auVar39._12_4_ = local_1ec;
          ldexp__func_50((float16 *)local_260._4_4_,(float16)auVar39,local_1e8);
        }
        *(uint *)in_ECX = local_48[2];
        *(uint *)((int)in_ECX + 4) = local_48[3];
        *(uint *)((int)in_ECX + 8) = local_48[4];
        *(undefined4 *)((int)in_ECX + 0xc) = uStack_34;
        return in_ECX;
      }
      auVar30._4_4_ = iVar76;
      auVar30._0_4_ = local_1d4;
      auVar30._8_4_ = uVar85;
      auVar30._12_4_ = uVar86;
      ldexp__func_50(local_1dc,(float16)auVar30,iVar87);
      auVar31._4_4_ = iVar76;
      auVar31._0_4_ = local_1d4;
      auVar31._8_4_ = local_1f0;
      auVar31._12_4_ = local_1ec;
      auVar64._4_4_ = local_1e4;
      auVar64._0_4_ = local_1e8;
      auVar64._8_4_ = local_270;
      auVar64._12_4_ = local_26c;
      __addtf3((float16 *)&local_280,(float16)auVar31,(float16)auVar64);
      local_2a8 = local_278;
      local_2b0 = local_280;
      local_2ac = local_27c;
      local_2a4 = local_274;
      goto LAB_0041a2ad;
    }
  }
  auVar6._4_4_ = uVar78;
  auVar6._0_4_ = uVar79;
  auVar6._8_4_ = in_EDX;
  auVar6._12_4_ = __return_storage_ptr__;
  auVar41._4_4_ = param_1._0_4_;
  auVar41._0_4_ = in_stack_00000008;
  auVar41._8_4_ = param_1._4_4_;
  auVar41._12_4_ = param_1._8_4_;
  __multf3((float16 *)&local_2a0,(float16)auVar6,(float16)auVar41);
  auVar7._4_4_ = uVar78;
  auVar7._0_4_ = uVar79;
  auVar7._8_4_ = local_2a0;
  auVar7._12_4_ = local_29c;
  auVar42._4_4_ = local_294;
  auVar42._0_4_ = local_298;
  auVar42._8_4_ = param_2._4_4_;
  auVar42._12_4_ = param_2._8_4_;
  __addtf3((float16 *)&local_2b0,(float16)auVar7,(float16)auVar42);
LAB_0041a2ad:
  *(uint *)in_ECX = local_2b0;
  *(float16 **)((int)in_ECX + 4) = local_2ac;
  *(uint *)((int)in_ECX + 8) = local_2a8;
  *(uint *)((int)in_ECX + 0xc) = local_2a4;
  return in_ECX;
}

