
void FUN_00409940(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,undefined4 param_7,undefined4 param_8,undefined4 param_9,uint param_10
                 ,int param_11)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  undefined4 uVar14;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  uint *puVar15;
  int iVar16;
  int iVar17;
  uint local_340;
  undefined4 local_33c;
  undefined4 local_338;
  undefined4 local_334;
  uint local_308;
  uint local_304;
  uint local_300;
  uint local_2fc;
  uint local_2f8;
  uint uStack_2f4;
  uint uStack_2f0;
  uint local_2ec;
  undefined8 local_2e8;
  undefined8 uStack_2e0;
  undefined8 local_2d8;
  undefined8 uStack_2d0;
  undefined8 local_2c8;
  undefined8 uStack_2c0;
  undefined8 local_2b8;
  undefined8 uStack_2b0;
  undefined8 local_2a8;
  undefined8 uStack_2a0;
  undefined8 local_298;
  undefined8 uStack_290;
  undefined8 local_288;
  undefined8 uStack_280;
  undefined8 local_278;
  undefined8 uStack_270;
  undefined8 local_268;
  undefined8 uStack_260;
  undefined8 local_258;
  undefined8 uStack_250;
  undefined8 local_248;
  undefined8 uStack_240;
  undefined8 local_238;
  undefined8 uStack_230;
  undefined8 local_228;
  undefined8 uStack_220;
  undefined8 local_218;
  undefined8 uStack_210;
  undefined8 local_208;
  undefined8 uStack_200;
  undefined8 local_1f8;
  undefined8 uStack_1f0;
  undefined8 local_1e8;
  undefined8 uStack_1e0;
  undefined8 local_1d8;
  undefined8 uStack_1d0;
  undefined8 local_1c8;
  undefined8 uStack_1c0;
  undefined8 local_1b8;
  undefined8 uStack_1b0;
  undefined8 local_1a8;
  undefined8 uStack_1a0;
  undefined8 local_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined8 local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158 [2];
  uint local_148;
  uint local_144;
  uint local_140;
  uint local_13c;
  undefined8 local_138 [2];
  undefined8 local_128 [2];
  undefined8 local_118 [2];
  uint local_108;
  uint local_104;
  uint local_100;
  uint uStack_fc;
  uint local_f8 [2];
  undefined4 uStack_f0;
  undefined4 uStack_ec;
  undefined8 local_e8;
  undefined4 uStack_e0;
  undefined4 uStack_dc;
  uint local_d8 [4];
  uint auStack_c8 [4];
  uint local_b8;
  uint local_b4;
  uint local_b0;
  uint local_ac;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98 [2];
  undefined8 local_88 [2];
  uint local_78 [2];
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  uint local_58;
  uint uStack_54;
  uint local_50;
  uint local_4c;
  
  uVar13 = param_6 & 0x7fffffff;
  if (uVar13 < 0x7fff0000 ||
      0x7fff0000 - uVar13 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
    if (uVar13 < 0x3ffe5944 &&
        (uint)(0x17acc4ef < param_5 ||
              param_5 + 0xe8533b11 <
              (uint)(0x88b97785 < param_4 || param_4 + 0x7746887b < (uint)(0x729b280e < param_3)))
        <= uVar13 + 0xc001a6bd) {
      puVar15 = &DAT_004329b0;
    }
    else {
      puVar15 = &DAT_004329b8;
      if ((uVar13 == 0x3ffe5943 && param_4 == 0x88b97785) &&
          (param_5 == 0x17acc4ef && param_3 == 0x729b280f)) {
        puVar15 = &DAT_004329a8;
      }
    }
  }
  else {
    puVar15 = &DAT_004329a0;
  }
  iVar16 = (*puVar15 & 0x80000000) + (~puVar15[1] & 1);
  uVar14 = 0;
  if (iVar16 == 0) {
    if (uVar13 < 0x7fff0000 ||
        0x7fff0000 - uVar13 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
      if ((uVar13 == 0 && param_4 == 0) && (param_3 == 0 && param_5 == 0)) {
        puVar15 = &DAT_004329a8;
      }
      else {
        puVar15 = &DAT_004329b8;
        if ((int)param_6 < 0) {
          puVar15 = &DAT_004329b0;
        }
      }
    }
    else {
      puVar15 = &DAT_004329a0;
    }
    iVar17 = (~*puVar15 & 0x80000000) + (~puVar15[1] & 1);
    local_78[0] = 0xc51701b8;
    local_78[1] = 0x8469898c;
    local_70 = 0x3ffe921fb54442d1;
    if (iVar17 != 0) {
      param_6 = param_6 ^ 0x80000000;
    }
    local_60 = CONCAT44(param_6,param_5);
    local_68 = CONCAT44(param_4,param_3);
    if (iVar17 != 0) {
      param_10 = param_10 ^ 0x80000000;
    }
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    local_68 = CONCAT44(param_8,param_7);
    local_78[0] = 0x20bbea60;
    local_78[1] = 0xa67cc740;
    local_70 = 0x3f8bcd129024e088;
    local_60 = CONCAT44(param_10,param_9);
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    bVar1 = iVar17 == 0;
    local_338 = 0;
    local_334 = 0;
    local_340 = 0;
    local_33c = 0;
    uVar14 = extraout_r1;
    param_4 = uStack_54;
    param_5 = local_50;
    param_3 = local_58;
    param_6 = local_4c;
  }
  else {
    local_338 = param_8;
    local_334 = param_7;
    bVar1 = false;
    local_340 = param_10;
    local_33c = param_9;
  }
  FUN_0041e9cc((undefined8 *)&local_308,uVar14,param_3,param_4,param_5,param_6,param_3,param_4,
               param_5,param_6);
  FUN_0041e9cc((undefined8 *)&local_2f8,local_2fc,local_308,local_304,local_300,local_2fc,local_308,
               local_304,local_300,local_2fc);
  FUN_0041e9cc(&local_2e8,0xbdba6f43,local_2f8,uStack_2f4,uStack_2f0,local_2ec,0,0xa0000000,
               0xbdba6f43,0x3fde47ed);
  local_68 = local_2e8;
  local_60 = uStack_2e0;
  local_78[0] = 0;
  local_78[1] = 0x40000000;
  local_70 = 0x3fe1a92fc98c2955;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_2d8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_2d8;
  local_60 = uStack_2d0;
  local_78[0] = 0;
  local_78[1] = 0xa0000000;
  local_70 = 0x3fe294c0668da786;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_2c8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_2c8;
  local_60 = uStack_2c0;
  local_78[0] = 0;
  local_78[1] = 0x20000000;
  local_70 = 0x3fe2dc6c702a0526;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_2b8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_2b8;
  local_60 = uStack_2b0;
  local_78[0] = 0;
  local_78[1] = 0x90000000;
  local_70 = 0x3fe49baa1b122321;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_2a8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_2a8;
  local_60 = uStack_2a0;
  local_78[0] = 0xf50081fc;
  local_78[1] = 0x9a520f98;
  local_70 = 0x3fe72f3190f4718a;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_298,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_298;
  local_60 = uStack_290;
  local_78[0] = 0x1057dfe3;
  local_78[1] = 0xe0bdd70;
  local_70 = 0x3fe9cd2a5a292b18;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_288,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_288;
  local_60 = uStack_280;
  local_78[0] = 0xfbc00267;
  local_78[1] = 0x13df38d0;
  local_70 = 0x3fec5ef2daf21d11;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_278,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_278;
  local_60 = uStack_270;
  local_78[0] = 0xff7afd50;
  local_78[1] = 0xc81be49e;
  local_70 = 0x3fef0b132d39f055;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_268,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_268;
  local_60 = uStack_260;
  local_78[0] = 0xdc518d6c;
  local_78[1] = 0xed942df;
  local_70 = 0x3ff1967e18afcb18;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_258,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_258;
  local_60 = uStack_250;
  local_78[0] = 0x26649efe;
  local_78[1] = 0x477dfcf7;
  local_70 = 0x3ff4355824803674;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_248,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_248;
  local_60 = uStack_240;
  local_78[0] = 0x84e27b37;
  local_78[1] = 0xfb5fed8e;
  local_70 = 0x3ff6d6d3d0e157dd;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_238,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_238;
  local_60 = uStack_230;
  local_78[0] = 0xe09d8bcd;
  local_78[1] = 0x9f32d6bb;
  local_70 = 0x3ff9664f4882c10f;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_228,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_228;
  local_60 = uStack_220;
  local_78[0] = 0x11111eb5;
  local_78[1] = 0x11111111;
  local_70 = 0x3ffc111111111111;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_218,0x6cbc779a,local_2f8,uStack_2f4,uStack_2f0,local_2ec,0,0x90000000,
               0x6cbc779a,0xbfe05110);
  local_68 = local_218;
  local_60 = uStack_210;
  local_78[0] = 0;
  local_78[1] = 0x80000000;
  local_70 = 0xbfe22e763b884526;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_208,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_208;
  local_60 = uStack_200;
  local_78[0] = 0;
  local_78[1] = 0x60000000;
  local_70 = 0xbfe19ecef3569ebb;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_1f8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_1f8;
  local_60 = uStack_1f0;
  local_78[0] = 0;
  local_78[1] = 0x90000000;
  local_70 = 0x3fe307385dfb2452;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_1e8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_1e8;
  local_60 = uStack_1e0;
  local_78[0] = 0;
  local_78[1] = 0x80000000;
  local_70 = 0x3fe5e8a759297793;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_1d8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_1d8;
  local_60 = uStack_1d0;
  local_78[0] = 0xa6f7d518;
  local_78[1] = 0xc01a31d0;
  local_70 = 0x3fe875c7357d0298;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_1c8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_1c8;
  local_60 = uStack_1c0;
  local_78[0] = 0x4c96626;
  local_78[1] = 0x4988cdaa;
  local_70 = 0x3feb1c77d6eac023;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_1b8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_1b8;
  local_60 = uStack_1b0;
  local_78[0] = 0x59d90b6;
  local_78[1] = 0xbfa2fbc1;
  local_70 = 0x3fedb0f72d33eff7;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_1a8,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_1a8;
  local_60 = uStack_1a0;
  local_78[0] = 0x79b9f2cd;
  local_78[1] = 0x5bc7e2aa;
  local_70 = 0x3ff0497d8eea21e9;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_198,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_198;
  local_60 = uStack_190;
  local_78[0] = 0x16f614c2;
  local_78[1] = 0x6e0aceb7;
  local_70 = 0x3ff2f57d7734d165;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_188,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_188;
  local_60 = uStack_180;
  local_78[0] = 0xe7c2c92e;
  local_78[1] = 0x2b5fce9e;
  local_70 = 0x3ff57da36452b75e;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_178,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_178;
  local_60 = uStack_170;
  local_78[0] = 0x762322ee;
  local_78[1] = 0xc8f5b4f5;
  local_70 = 0x3ff8226e355e6c23;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(&local_168,uStack_54,local_2f8,uStack_2f4,uStack_2f0,local_2ec,local_58,uStack_54,
               local_50,local_4c);
  local_68 = local_168;
  local_60 = uStack_160;
  local_78[0] = 0x1b694cd6;
  local_78[1] = 0xba1ba1ba;
  local_70 = 0x3ffaba1ba1ba1ba1;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(local_158,uStack_54,local_308,local_304,local_300,local_2fc,local_58,uStack_54,
               local_50,local_4c);
  FUN_0041e9cc((undefined8 *)&local_148,extraout_r1_00,local_308,local_304,local_300,local_2fc,
               param_3,param_4,param_5,param_6);
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(local_138,uStack_54,local_148,local_144,local_140,local_13c,local_58,uStack_54,
               local_50,local_4c);
  local_60 = CONCAT44(local_340,local_33c);
  local_68 = CONCAT44(local_338,local_334);
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(local_128,uStack_54,local_308,local_304,local_300,local_2fc,local_58,uStack_54,
               local_50,local_4c);
  local_70 = CONCAT44(local_340,local_33c);
  local_78[1] = local_338;
  local_78[0] = local_334;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  FUN_0041e9cc(local_118,0x55555555,0x55555553,0x55555555,0x55555555,0x3ffd5555,local_148,local_144,
               local_140,local_13c);
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  local_70 = CONCAT44(param_6,param_5);
  local_78[1] = param_4;
  local_78[0] = param_3;
  FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  uVar10 = local_4c;
  uVar7 = local_50;
  uVar4 = uStack_54;
  uVar13 = local_58;
  if (iVar16 == 0) {
    FUN_0041e9cc((undefined8 *)&local_108,local_50,local_58,uStack_54,local_50,local_4c,local_58,
                 uStack_54,local_50,local_4c);
    iVar16 = -0x40010000;
    if (param_11 == 0) {
      iVar16 = 0x3fff0000;
    }
    uVar13 = param_11 * -2 + 1;
    if ((int)uVar13 < 0) {
      uVar13 = -uVar13;
    }
    uVar13 = iVar16 + (uVar13 & 0x7ffe) * 0x10000;
    local_60 = (ulonglong)uVar13 << 0x20;
    local_68 = 0;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    FUN_0041d088(local_f8,uStack_54,local_108,local_104,local_100,uStack_fc,local_58,uStack_54,
                 local_50,local_4c);
    local_60 = CONCAT44(uStack_ec,uStack_f0) ^ 0x8000000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    local_70 = CONCAT44(param_6,param_5);
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    FUN_0041e9cc(&local_e8,uStack_54,0,0,0,0x40000000,local_58,uStack_54,local_50,local_4c);
    local_70 = (ulonglong)uVar13 << 0x20;
    local_78[0] = 0;
    local_78[1] = 0;
    local_60 = CONCAT44(uStack_dc,uStack_e0) ^ 0x8000000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    puVar15 = auStack_c8;
    if (bVar1) {
      local_4c = local_4c ^ 0x80000000;
      puVar15 = local_d8;
    }
    *puVar15 = local_58;
    puVar15[1] = uStack_54;
    puVar15[2] = local_50;
    puVar15[3] = local_4c;
    local_58 = *puVar15;
    uStack_54 = puVar15[1];
    local_50 = puVar15[2];
    local_4c = puVar15[3];
  }
  else {
    if (param_11 == 0) {
      *param_1 = local_58;
      param_1[1] = uStack_54;
      param_1[2] = local_50;
      param_1[3] = local_4c;
      return;
    }
    local_68 = 0;
    local_60 = 0x401f000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    local_68 = 0;
    local_60 = 0xc01f000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    uVar11 = local_4c;
    uVar8 = local_50;
    uVar5 = uStack_54;
    uVar2 = local_58;
    local_60 = CONCAT44(param_6,param_5) ^ 0x8000000000000000;
    local_68 = CONCAT44(param_4,param_3);
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    local_60 = CONCAT44(local_4c,local_50) ^ 0x8000000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    uVar12 = local_4c;
    uVar9 = local_50;
    uVar6 = uStack_54;
    uVar3 = local_58;
    FUN_0041d088(&local_b8,0,0,0,0,0xbfff0000,uVar13,uVar4,uVar7,uVar10);
    local_68 = 0;
    local_60 = 0x401f000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    local_68 = 0;
    local_60 = 0xc01f000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    uVar10 = local_4c;
    uVar7 = local_50;
    uVar4 = uStack_54;
    uVar13 = local_58;
    FUN_0041e9cc(&local_a8,extraout_r1_01,local_58,uStack_54,local_50,local_4c,uVar2,uVar5,uVar8,
                 uVar11);
    local_68 = local_a8;
    local_60 = uStack_a0;
    local_78[0] = 0;
    local_78[1] = 0;
    local_70 = 0x3fff000000000000;
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    FUN_0041e9cc(local_98,extraout_r1_02,uVar13,uVar4,uVar7,uVar10,uVar3,uVar6,uVar9,uVar12);
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
    FUN_0041e9cc(local_88,uStack_54,local_b8,local_b4,local_b0,local_ac,local_58,uStack_54,local_50,
                 local_4c);
    FUN_0041fa50(&local_58,local_78,(uint *)&local_68);
  }
  *param_1 = local_58;
  param_1[1] = uStack_54;
  param_1[2] = local_50;
  param_1[3] = local_4c;
  return;
}

