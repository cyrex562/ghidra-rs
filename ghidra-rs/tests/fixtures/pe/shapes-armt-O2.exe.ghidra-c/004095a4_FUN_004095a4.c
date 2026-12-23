
void FUN_004095a4(uint *param_1,uint *param_2,uint *param_3,int param_4)

{
  ushort uVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  uint *puVar9;
  short sVar10;
  uint uVar11;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  undefined4 extraout_r1_03;
  undefined4 extraout_r1_04;
  undefined4 extraout_r1_05;
  uint uVar12;
  uint extraout_r2;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  ushort uVar19;
  bool bVar20;
  undefined8 uVar21;
  uint local_254;
  uint local_24c;
  uint local_228;
  uint local_224;
  uint local_220;
  undefined4 uStack_21c;
  uint local_218;
  uint uStack_214;
  uint local_210;
  undefined4 uStack_20c;
  uint local_208;
  undefined4 uStack_204;
  undefined2 local_200;
  uint local_1f8;
  undefined4 uStack_1f4;
  undefined2 local_1f0;
  uint local_1e8;
  undefined4 uStack_1e4;
  undefined2 local_1e0;
  uint local_1d8;
  undefined4 uStack_1d4;
  undefined2 local_1d0;
  uint local_1c8;
  undefined4 uStack_1c4;
  undefined2 local_1c0;
  uint local_1b8;
  undefined4 uStack_1b4;
  undefined2 local_1b0;
  uint local_1a8;
  undefined4 uStack_1a4;
  undefined2 local_1a0;
  uint local_198;
  undefined4 uStack_194;
  undefined2 local_190;
  uint local_188;
  undefined4 uStack_184;
  undefined2 local_180;
  uint local_178;
  undefined4 uStack_174;
  undefined2 local_170;
  uint local_168;
  undefined4 uStack_164;
  undefined2 local_160;
  uint local_158;
  undefined4 uStack_154;
  undefined2 local_150;
  uint local_148;
  undefined4 uStack_144;
  undefined2 local_140;
  uint local_138;
  undefined4 uStack_134;
  undefined2 local_130;
  uint local_128;
  uint uStack_124;
  uint local_120;
  undefined4 uStack_11c;
  uint local_118;
  undefined4 uStack_114;
  undefined2 local_110;
  uint local_108;
  undefined4 uStack_104;
  undefined2 local_100;
  uint local_f8;
  undefined4 uStack_f4;
  undefined2 local_f0;
  uint local_e8;
  uint local_e4;
  uint local_e0;
  undefined4 uStack_dc;
  uint local_d8;
  undefined4 uStack_d4;
  ushort local_d0;
  uint local_c8;
  undefined4 uStack_c4;
  ushort local_c0;
  uint local_b8;
  uint uStack_b4;
  ushort local_b0;
  uint local_a8;
  uint uStack_a4;
  uint local_a0;
  undefined4 uStack_9c;
  uint local_98;
  uint local_94;
  uint local_90;
  undefined4 local_8c;
  uint local_88;
  undefined4 uStack_84;
  undefined2 local_80;
  uint local_78;
  undefined4 uStack_74;
  undefined2 local_70;
  uint local_68;
  undefined4 uStack_64;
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
  
  uVar16 = *param_2;
  uVar14 = param_2[1];
  uVar7 = *(uint *)((int)param_2 + 10);
  uVar18 = *param_3;
  local_254 = param_3[1];
  uVar19 = (ushort)param_3[2];
  uVar12 = (uint)*(ushort *)((int)param_2 + 0xe);
  uVar1 = (ushort)param_2[2];
  uVar15 = (uint)(short)uVar1;
  uVar11 = uVar1 & 0x7fff;
  if ((uVar11 != 0x7fff) || (uVar14 == 0x80000000 && uVar16 == 0)) {
    uVar17 = uVar16 ^ 0x6277c45d | uVar14 ^ 0xaca18bd6;
    bVar20 = uVar17 == 0;
    if (bVar20) {
      uVar17 = 0x3ffe;
    }
    if ((bVar20 && uVar11 == uVar17) ||
       (0x3ffd < uVar11 &&
        (uint)(uVar14 < 0xaca18bd6 || 0xaca18bd6 - uVar14 < (uint)(uVar16 < 0x6277c45d)) <=
        0x3ffe - uVar11)) {
      local_54 = 0xc90fdaa2;
      local_58 = 0x2168c235;
      local_50 = 0x3ffe;
      bVar20 = (uVar1 & 0x7fff) == 0;
      if ((uVar16 == 0 && bVar20) && uVar14 == 0) {
        uVar11 = uVar15;
      }
      local_40 = (ushort)uVar11 ^ 0x8000;
      bVar4 = uVar16 != 0;
      bVar20 = !bVar20;
      bVar2 = uVar14 != 0;
      local_48 = uVar16;
      local_44 = uVar14;
      FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
      uVar1 = local_30;
      uVar12 = local_34;
      uVar11 = local_38;
      local_54 = 0xece675d1;
      local_58 = 0xfc8f8cbb;
      local_50 = 0xbfbc;
      local_24c = 0;
      bVar3 = (int)uVar15 < 0 && ((bVar4 || bVar20) || bVar2);
      if ((int)uVar15 >= 0 || (!bVar4 && !bVar20) && !bVar2) {
        uVar19 = uVar19 ^ 0x8000;
      }
      local_48 = uVar18;
      local_44 = local_254;
      local_40 = uVar19;
      FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
      local_48 = local_38;
      local_44 = local_34;
      local_40 = local_30;
      local_58 = uVar11;
      local_54 = uVar12;
      local_50 = uVar1;
      FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
      uVar7 = 1;
      bVar20 = true;
      uVar15 = (uint)local_30;
      local_254 = 0;
      uVar19 = 0;
      uVar12 = extraout_r2;
      uVar14 = local_34;
      uVar16 = local_38;
      goto LAB_00409700;
    }
  }
  bVar20 = false;
  bVar3 = false;
  local_24c = uVar18;
LAB_00409700:
  uVar11 = uVar12 << 0x10 | uVar7 >> 0x10;
  uVar7 = uVar15 & 0xffff | uVar7 << 0x10;
  FUN_0041f86a(&local_228,uVar11,uVar16,uVar14,uVar7,uVar11,uVar16,uVar14,uVar7);
  FUN_0041f86a(&local_218,extraout_r1,local_228,local_224,local_220,uStack_21c,local_228,local_224,
               local_220);
  FUN_0041f86a(&local_208,0x643f800,local_218,uStack_214,local_210,uStack_20c,0x643f800,0x9c1aa1b6,
               0x3fec);
  local_48 = local_208;
  local_44 = uStack_204;
  local_54 = 0x835ac8a0;
  local_40 = local_200;
  local_58 = 0xd3659800;
  local_50 = 0x3fee;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_1f8,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_1f8;
  local_44 = uStack_1f4;
  local_54 = 0x97af2b1f;
  local_40 = local_1f0;
  local_58 = 0x2a43f000;
  local_50 = 0x3fef;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_1e8,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_1e8;
  local_44 = uStack_1e4;
  local_54 = 0xcbbf7e13;
  local_40 = local_1e0;
  local_58 = 0x4037a000;
  local_50 = 0x3ff1;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_1d8,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_1d8;
  local_44 = uStack_1d4;
  local_54 = 0x9aac9ac3;
  local_40 = local_1d0;
  local_58 = 0x42dc1800;
  local_50 = 0x3ff4;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_1c8,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_1c8;
  local_44 = uStack_1c4;
  local_54 = 0xeb69e8c2;
  local_40 = local_1c0;
  local_58 = 0xebffc000;
  local_50 = 0x3ff6;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_1b8,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_1b8;
  local_44 = uStack_1b4;
  local_54 = 0xb327a441;
  local_40 = local_1b0;
  local_58 = 0x660e1000;
  local_50 = 0x3ff9;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_1a8,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_1a8;
  local_44 = uStack_1a4;
  local_54 = 0x88888888;
  local_58 = 0x888893c3;
  local_40 = local_1a0;
  local_50 = 0x3ffc;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  uVar1 = local_30;
  uVar12 = local_34;
  uVar11 = local_38;
  FUN_0041f86a(&local_198,0xdad5f79d,local_218,uStack_214,local_210,uStack_20c,0xd25ac800,0xdad5f79d
               ,0xbfec);
  local_48 = local_198;
  local_44 = uStack_194;
  local_54 = 0xa2606c06;
  local_40 = local_190;
  local_58 = 0x6344b000;
  local_50 = 0x3fec;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_188,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_188;
  local_44 = uStack_184;
  local_54 = 0xa13ad04d;
  local_40 = local_180;
  local_58 = 0x9e756000;
  local_50 = 0x3ff0;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_178,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_178;
  local_44 = uStack_174;
  local_54 = 0xfab12101;
  local_40 = local_170;
  local_58 = 0x35adf000;
  local_50 = 0x3ff2;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_168,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_168;
  local_44 = uStack_164;
  local_54 = 0xbed1aa55;
  local_40 = local_160;
  local_58 = 0x1fcb5800;
  local_50 = 0x3ff5;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_158,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_158;
  local_44 = uStack_154;
  local_54 = 0x91371aae;
  local_40 = local_150;
  local_58 = 0xbb09000;
  local_50 = 0x3ff8;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_148,local_34,local_218,uStack_214,local_210,uStack_20c,local_38,local_34,
               (uint)local_30);
  local_48 = local_148;
  local_44 = uStack_144;
  local_54 = 0xdd0dd0dd;
  local_40 = local_140;
  local_58 = 0xdc13ba2;
  local_50 = 0x3ffa;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_138,local_34,local_228,local_224,local_220,uStack_21c,local_38,local_34,
               (uint)local_30);
  FUN_0041f86a(&local_128,extraout_r1_00,local_228,local_224,local_220,uStack_21c,uVar16,uVar14,
               uVar7);
  local_54 = uVar12;
  local_58 = uVar11;
  local_50 = uVar1;
  local_48 = local_138;
  local_44 = uStack_134;
  local_40 = local_130;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_118,local_34,local_128,uStack_124,local_120,uStack_11c,local_38,local_34,
               (uint)local_30);
  local_58 = local_118;
  local_54 = uStack_114;
  local_50 = local_110;
  local_44 = local_254;
  local_48 = local_24c;
  local_40 = uVar19;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041f86a(&local_108,local_34,local_228,local_224,local_220,uStack_21c,local_38,local_34,
               (uint)local_30);
  local_48 = local_108;
  local_44 = uStack_104;
  local_40 = local_100;
  local_58 = local_24c;
  local_54 = local_254;
  local_50 = uVar19;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  uVar1 = local_30;
  uVar12 = local_34;
  uVar11 = local_38;
  FUN_0041f86a(&local_f8,extraout_r1_01,0xaaaaaaa5,0xaaaaaaaa,0x3ffd,0,local_128,uStack_124,
               local_120);
  local_48 = local_f8;
  local_44 = uStack_f4;
  local_40 = local_f0;
  local_58 = uVar11;
  local_54 = uVar12;
  local_50 = uVar1;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  uVar19 = local_30;
  uVar7 = local_34;
  uVar11 = local_38;
  uVar1 = (ushort)uVar15;
  local_48 = local_38;
  local_44 = local_34;
  local_40 = local_30;
  local_58 = uVar16;
  local_54 = uVar14;
  local_50 = uVar1;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  uVar6 = local_30;
  uVar15 = local_34;
  uVar12 = local_38;
  uVar18 = (uint)local_30;
  if (bVar20) {
    FUN_0041f86a(&local_e8,extraout_r1_02,local_38,local_34,uVar18,0,local_38,local_34,uVar18);
    local_54 = uVar15;
    uVar15 = param_4 * -2 + 1;
    if ((int)uVar15 < 0) {
      uVar15 = -uVar15;
    }
    sVar10 = -0x4001;
    if (param_4 == 0) {
      sVar10 = 0x3fff;
    }
    sVar10 = (short)(uVar15 >> 1) + sVar10;
    local_44 = 0x80000000;
    local_48 = 0;
    local_58 = uVar12;
    local_50 = uVar6;
    local_40 = sVar10;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    FUN_0041e2ec(&local_d8,local_34,local_e8,local_e4,local_e0,uStack_dc,local_38,local_34,
                 (uint)local_30);
    local_48 = local_d8;
    local_44 = uStack_d4;
    local_40 = local_d0 ^ 0x8000;
    local_58 = uVar11;
    local_54 = uVar7;
    local_50 = uVar19;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    local_48 = local_38;
    local_44 = local_34;
    local_40 = local_30;
    local_58 = uVar16;
    local_54 = uVar14;
    local_50 = uVar1;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    FUN_0041f86a(&local_c8,local_34,0,0x80000000,0x4000,0,local_38,local_34,(uint)local_30);
    local_48 = local_c8;
    local_44 = uStack_c4;
    local_40 = local_c0 ^ 0x8000;
    local_58 = 0;
    local_54 = 0x80000000;
    local_50 = sVar10;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    if (bVar3) {
      local_b8 = local_38;
      uStack_b4 = local_34;
      puVar9 = &local_b8;
      local_b0 = local_30 ^ 0x8000;
    }
    else {
      local_a8 = local_38;
      uStack_a4 = local_34;
      puVar9 = &local_a8;
      local_a0 = (uint)local_30;
      uStack_9c = 0;
    }
    uVar21 = *(undefined8 *)(puVar9 + 2);
    *(undefined8 *)param_1 = *(undefined8 *)puVar9;
    *(undefined8 *)(param_1 + 2) = uVar21;
  }
  else if (param_4 == 0) {
    *param_1 = local_38;
    param_1[1] = local_34;
    param_1[2] = uVar18;
    param_1[3] = 0;
  }
  else {
    local_40 = 0x401f;
    local_44 = 0x80000000;
    local_48 = 0;
    local_58 = local_38;
    local_54 = local_34;
    local_50 = local_30;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = local_34;
    local_50 = local_30;
    local_40 = 0xc01f;
    local_48 = 0;
    local_44 = 0x80000000;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    uVar5 = local_34;
    uVar17 = local_38;
    local_58 = local_38;
    local_54 = local_34;
    uVar13 = (uint)local_30;
    local_40 = uVar1 ^ 0x8000;
    local_50 = local_30;
    local_48 = uVar16;
    local_44 = uVar14;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    local_48 = local_38;
    local_44 = local_34;
    local_40 = local_30 ^ 0x8000;
    local_58 = uVar11;
    local_54 = uVar7;
    local_50 = uVar19;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    uVar16 = local_34;
    uVar11 = local_38;
    uVar8 = (uint)local_30;
    FUN_0041e2ec(&local_98,extraout_r1_03,0,0x80000000,0xbfff,0,uVar12,uVar15,uVar18);
    local_58 = local_98;
    local_54 = local_94;
    local_50 = (ushort)local_90;
    local_40 = 0x401f;
    local_48 = 0;
    local_44 = 0x80000000;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = local_34;
    local_50 = local_30;
    local_40 = 0xc01f;
    local_48 = 0;
    local_44 = 0x80000000;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    uVar1 = local_30;
    uVar7 = local_34;
    uVar12 = local_38;
    uVar18 = (uint)local_30;
    FUN_0041f86a(&local_88,extraout_r1_04,local_38,local_34,uVar18,0,uVar17,uVar5,uVar13);
    local_48 = local_88;
    local_44 = uStack_84;
    local_40 = local_80;
    local_50 = 0x3fff;
    local_54 = 0x80000000;
    local_58 = 0;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    uVar19 = local_30;
    uVar15 = local_34;
    uVar14 = local_38;
    FUN_0041f86a(&local_78,extraout_r1_05,uVar12,uVar7,uVar18,0,uVar11,uVar16,uVar8);
    local_48 = local_78;
    local_44 = uStack_74;
    local_40 = local_70;
    local_58 = uVar14;
    local_54 = uVar15;
    local_50 = uVar19;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    FUN_0041f86a(&local_68,local_34,local_98,local_94,local_90,local_8c,local_38,local_34,
                 (uint)local_30);
    local_48 = local_68;
    local_44 = uStack_64;
    local_40 = local_60;
    local_58 = uVar12;
    local_54 = uVar7;
    local_50 = uVar1;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    *param_1 = local_38;
    param_1[1] = local_34;
    *(ushort *)(param_1 + 2) = local_30;
  }
  return;
}

