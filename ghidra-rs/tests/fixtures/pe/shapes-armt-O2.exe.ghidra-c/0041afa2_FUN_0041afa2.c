
void FUN_0041afa2(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7,uint param_8,uint param_9,undefined4 param_10,
                 uint param_11,uint param_12,uint param_13,undefined4 param_14,uint param_15,
                 uint param_16,uint param_17)

{
  ushort uVar1;
  uint uVar2;
  undefined2 uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint extraout_r1;
  uint uVar7;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  undefined4 extraout_r1_03;
  undefined4 extraout_r1_04;
  undefined4 extraout_r1_05;
  undefined4 extraout_r1_06;
  undefined4 extraout_r1_07;
  undefined2 uVar8;
  uint uVar9;
  uint *puVar10;
  ushort uVar11;
  uint uVar12;
  int iVar13;
  bool bVar14;
  int local_1fc;
  uint local_1e0;
  uint local_1d4;
  uint local_1c8;
  uint local_1a8;
  uint uStack_1a4;
  ushort local_1a0;
  uint local_198;
  uint local_194;
  undefined2 local_190;
  uint local_188;
  uint local_184;
  ushort local_180;
  uint local_17e;
  ushort local_17a;
  uint local_178;
  uint local_174;
  ushort local_170;
  uint local_168;
  uint uStack_164;
  ushort local_160;
  uint local_15e;
  ushort local_15a;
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
  undefined4 uStack_124;
  undefined2 local_120;
  uint auStack_118 [4];
  uint local_108;
  uint local_104;
  uint local_100;
  uint local_f8;
  undefined4 uStack_f4;
  undefined2 local_f0;
  uint local_e8;
  undefined4 uStack_e4;
  ushort local_e0;
  uint auStack_d8 [4];
  uint local_c8;
  uint uStack_c4;
  uint local_c0;
  uint local_b8;
  uint uStack_b4;
  undefined2 local_b0;
  uint local_a8;
  uint uStack_a4;
  undefined2 local_a0;
  uint local_98;
  undefined4 uStack_94;
  undefined2 local_90;
  uint local_88;
  undefined4 uStack_84;
  ushort local_80;
  uint local_78;
  undefined4 uStack_74;
  undefined2 local_70;
  uint local_68;
  undefined4 uStack_64;
  ushort local_60;
  uint local_58;
  undefined4 local_54;
  undefined2 local_50;
  uint local_48;
  undefined4 uStack_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  FUN_0041544c(&local_1a8,param_13 & 0x7fff,param_11,param_12,(ushort)(param_13 & 0x7fff),0,param_15
               ,param_16,(ushort)param_17 & 0x7fff);
  uVar4 = param_9 & 0xffff;
  uVar5 = param_5 & 0xffff;
  uVar2 = local_1a0 & 0x7fff;
  uVar12 = param_12;
  if (uVar2 == 0x7fff) {
    bVar14 = local_1a8 == 0;
    local_1a8 = -local_1a8;
    local_1fc = 0x7fffffff;
    uVar6 = 0x7fff;
    if (0x7fffffff < uStack_1a4 && (uint)bVar14 <= 0x80000000 - uStack_1a4) {
      local_1fc = -0x80000000;
    }
LAB_0041b084:
    if (local_1fc + 0x80000001U < 2) {
      local_1d4 = 0;
      uStack_1a4 = uVar6;
    }
    else {
      local_198 = param_11;
      local_190 = (undefined2)param_13;
      local_194 = param_12;
      FUN_004092b4(&local_188,&local_198,-local_1fc);
      local_174 = param_16;
      local_178 = param_15;
      param_13 = (uint)local_180;
      local_170 = (ushort)param_17;
      FUN_004092b4(&local_168,&local_178,-local_1fc);
      local_1c8 = local_15e;
      local_1e0 = (uint)local_15a;
      param_17 = (uint)local_160;
      uStack_1a4 = extraout_r1;
      local_1a8 = (uint)local_17a;
      param_12 = local_184;
      param_16 = uStack_164;
      param_15 = local_168;
      uVar12 = local_17e;
      param_11 = local_188;
      local_1d4 = local_1fc;
    }
  }
  else {
    if ((local_1a0 & 0x7fff) != 0) {
      uVar6 = 0x3fff;
      local_1fc = uVar2 - 0x3fff;
      goto LAB_0041b084;
    }
    if ((local_1a8 != 0 || (local_1a0 & 0x7fff) != 0) || uStack_1a4 != 0) {
      uVar2 = uVar2 << 0x10 | uStack_1a4 >> 0x10;
      local_1fc = LZCOUNT(local_1a8 >> 0x10 | uStack_1a4 << 0x10) + 0x20;
      uVar6 = (local_1a8 | uStack_1a4) >> 0x10;
      if (uVar2 != 0) {
        local_1fc = LZCOUNT(uVar2);
      }
      local_1a8 = local_1a8 << 0x10;
      iVar13 = 0x40;
      if (local_1a8 != 0) {
        iVar13 = LZCOUNT(local_1a8);
      }
      if (((local_1a0 & 0x7fff) == 0 && (uStack_1a4 & 0xffff) == 0) && uVar6 == 0) {
        local_1fc = iVar13 + 0x40;
      }
      local_1fc = -0x3fee - local_1fc;
      goto LAB_0041b084;
    }
    local_1d4 = 0;
    local_1fc = -0x80000000;
  }
  uVar9 = param_13 & 0xffff | uVar12 << 0x10;
  FUN_0041f86a(&local_158,uStack_1a4,param_11,param_12,uVar9,local_1a8 << 0x10 | uVar12 >> 0x10,
               param_11,param_12,uVar9);
  uVar7 = param_17 & 0xffff | local_1c8 << 0x10;
  FUN_0041f86a(&local_148,uVar7,param_15,param_16,uVar7,local_1e0 << 0x10 | local_1c8 >> 0x10,
               param_15,param_16,uVar7);
  local_48 = local_148;
  uStack_44 = uStack_144;
  local_40 = local_140;
  local_58 = local_158;
  local_54 = uStack_154;
  local_50 = local_150;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  uVar1 = local_30;
  uVar2 = local_34;
  uVar12 = local_38;
  uVar6 = (uint)local_30;
  FUN_0041f86a(&local_138,extraout_r1_00,param_3,param_4,uVar5,0,param_11,param_12,uVar9);
  FUN_0041f86a(&local_128,extraout_r1_01,param_7,param_8,uVar4,0,param_15,param_16,uVar7);
  local_48 = local_128;
  uStack_44 = uStack_124;
  local_40 = local_120;
  local_58 = local_138;
  local_54 = uStack_134;
  local_50 = local_130;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041e2ec(auStack_118,extraout_r1_02,local_38,local_34,(uint)local_30,0,uVar12,uVar2,uVar6);
  FUN_004092b4(&local_108,auStack_118,-local_1d4);
  FUN_0041f86a(&local_f8,extraout_r1_03,param_7,param_8,uVar4,0,param_11,param_12,uVar9);
  FUN_0041f86a(&local_e8,extraout_r1_04,param_3,param_4,uVar5,0,param_15,param_16,uVar7);
  local_48 = local_e8;
  uStack_44 = uStack_e4;
  local_40 = local_e0 ^ 0x8000;
  local_54 = uStack_f4;
  local_58 = local_f8;
  local_50 = local_f0;
  FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
  FUN_0041e2ec(auStack_d8,0,local_38,local_34,(uint)local_30,0,uVar12,uVar2,uVar6);
  FUN_004092b4(&local_c8,auStack_d8,-local_1d4);
  uVar3 = (undefined2)local_100;
  uVar8 = (undefined2)local_c0;
  if ((~local_100 & 0x7fff) != 0) goto LAB_0041b8a2;
  if (local_104 == 0x80000000 && local_108 == 0) goto LAB_0041b8a2;
  if ((~local_c0 & 0x7fff) != 0) goto LAB_0041b8a2;
  if (uStack_c4 == 0x80000000 && local_c8 == 0) goto LAB_0041b8a2;
  if (((uVar6 & 0x7fff) != 0x7fff) || (uVar2 == 0x80000000 && uVar12 == 0)) {
    if (((uVar1 & 0x7fff) != 0 || uVar12 != 0) || uVar2 != 0) {
      bVar14 = uVar12 == 0 && uVar2 == 0;
      if (uVar12 == 0 && uVar2 == 0) {
        bVar14 = uVar6 == 0;
      }
      if (!bVar14) goto LAB_0041b354;
    }
    if (((((~param_5 & 0x7fff) != 0) || (param_4 == 0x80000000 && param_3 == 0)) ||
        ((~param_9 & 0x7fff) != 0)) || (param_8 == 0x80000000 && param_7 == 0)) {
      uVar12 = param_13 & 0xffff | 0x7fff;
      FUN_0041f86a(&local_b8,param_13,0,0x80000000,uVar12,0,param_3,param_4,uVar5);
      FUN_0041f86a(&local_a8,extraout_r1_05,0,0x80000000,uVar12,0,param_7,param_8,uVar4);
      uStack_c4 = uStack_a4;
      local_108 = local_b8;
      local_c8 = local_a8;
      local_104 = uStack_b4;
      uVar8 = local_a0;
      uVar3 = local_b0;
      goto LAB_0041b8a2;
    }
  }
LAB_0041b354:
  uVar12 = param_5 & 0x7fff;
  if (((((uVar12 ^ 0x7fff) == 0 && param_3 == 0) && (param_4 ^ 0x80000000) == 0) ||
      (param_8 == 0x80000000 && ((param_9 & 0x7fff) == 0x7fff && param_7 == 0))) &&
     (((param_13 & 0x7fff) < 0x8000 && (uint)(0x7fffffff < param_12) <= (param_13 & 0x7fff) - 0x7fff
      && ((param_17 & 0x7fff) < 0x8000 &&
          (uint)(0x7fffffff < param_16) <= (param_17 & 0x7fff) - 0x7fff)))) {
    bVar14 = ((uVar12 ^ 0x7fff) == 0 && param_3 == 0) && (param_4 ^ 0x80000000) == 0;
    uVar1 = (ushort)param_5 & 0x8000;
    if (bVar14) {
      uVar1 = uVar1 | 0x3fff;
    }
    uVar12 = 0;
    if (bVar14) {
      uVar12 = 0x80000000;
    }
    FUN_0041f86a(&local_98,param_5,0,uVar12,(uint)uVar1,0,param_11,param_12,uVar9);
    uVar11 = (ushort)param_9 & 0x8000;
    uVar2 = param_9 & 0x7fff ^ 0x7fff | param_7;
    if (param_8 == 0x80000000 && uVar2 == 0) {
      uVar11 = uVar11 | 0x3fff;
    }
    uVar4 = 0;
    if (param_8 == 0x80000000 && uVar2 == 0) {
      uVar4 = 0x80000000;
    }
    FUN_0041f86a(&local_88,uVar2,0,uVar4,(uint)uVar11,0,param_15,param_16,uVar7);
    local_48 = local_88;
    uStack_44 = uStack_84;
    local_40 = local_80 ^ 0x8000;
    local_58 = local_98;
    local_54 = uStack_94;
    local_50 = local_90;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    if ((local_30 & 0x7fff) < 0x7fff ||
        0x7fff - (local_30 & 0x7fff) <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if (local_34 == 0 && ((local_30 & 0x7fff) == 0 && local_38 == 0)) {
        local_1d4 = 0xc0000000;
        local_1e0 = 0;
        puVar10 = (uint *)&DAT_00433a18;
      }
      else {
        puVar10 = &local_38;
        local_30 = local_30 | 0x7fff;
        local_1e0 = 0;
        local_1d4 = 0x80000000;
      }
    }
    else {
      local_1d4 = local_34 | 0x40000000;
      puVar10 = &local_38;
      local_1e0 = local_38;
    }
    uVar3 = (undefined2)puVar10[2];
    FUN_0041f86a(&local_78,param_12,0,uVar4,(uint)uVar11,0,param_11,param_12,uVar9);
    FUN_0041f86a(&local_68,extraout_r1_07,0,uVar12,(uint)uVar1,0,param_15,param_16,uVar7);
    local_48 = local_68;
    uStack_44 = uStack_64;
    local_40 = local_60 ^ 0x8000;
    local_58 = local_78;
    local_54 = uStack_74;
    local_50 = local_70;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    if ((local_30 & 0x7fff) < 0x7fff ||
        0x7fff - (local_30 & 0x7fff) <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if ((local_38 == 0 && (local_30 & 0x7fff) == 0) && local_34 == 0) {
        uStack_c4 = 0xc0000000;
        local_38 = 0;
        puVar10 = (uint *)&DAT_00433a18;
      }
      else {
        puVar10 = &local_38;
        local_38 = 0;
        local_30 = local_30 | 0x7fff;
        uStack_c4 = 0x80000000;
      }
    }
    else {
      puVar10 = &local_38;
      uStack_c4 = local_34 | 0x40000000;
    }
  }
  else {
    if (local_1fc != 0x7fffffff) goto LAB_0041b8a2;
    if (0x7fff < uVar12 || uVar12 - 0x7fff < (uint)(0x7fffffff < param_4)) goto LAB_0041b8a2;
    if (0x7fff < (param_9 & 0x7fff) || (param_9 & 0x7fff) - 0x7fff < (uint)(0x7fffffff < param_8))
    goto LAB_0041b8a2;
    uVar12 = 0;
    uVar1 = (ushort)param_13 & 0x8000;
    if (param_12 == 0x80000000 && ((param_13 & 0x7fff) == 0x7fff && param_11 == 0)) {
      uVar1 = uVar1 | 0x3fff;
      uVar12 = 0x80000000;
    }
    uVar6 = (uint)uVar1;
    FUN_0041f86a(&local_98,uVar6,param_3,param_4,uVar5,0,0,uVar12,uVar6);
    uVar1 = (ushort)param_17 & 0x8000;
    uVar2 = 0;
    if (param_16 == 0x80000000 && ((param_17 & 0x7fff) == 0x7fff && param_15 == 0)) {
      uVar2 = 0x80000000;
      uVar1 = uVar1 | 0x3fff;
    }
    FUN_0041f86a(&local_88,uVar2,param_7,param_8,uVar4,0,0,uVar2,(uint)uVar1);
    local_48 = local_88;
    uStack_44 = uStack_84;
    local_40 = local_80;
    local_58 = local_98;
    local_54 = uStack_94;
    local_50 = local_90;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    uVar7 = (uint)local_30;
    uVar9 = uVar7 & 0x7fff;
    if (uVar9 < 0x7fff ||
        0x7fff - uVar9 <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if (local_34 == 0x80000000 && (uVar9 == 0x7fff && local_38 == 0)) {
        local_1d4 = 0xc0000000;
        local_1e0 = 0;
        puVar10 = (uint *)&DAT_00433a18;
      }
      else {
        puVar10 = &local_38;
        local_1e0 = 0;
        local_30 = local_30 & 0x8000;
        uVar7 = 0;
        local_1d4 = 0;
      }
    }
    else {
      local_1d4 = local_34 | 0x40000000;
      puVar10 = &local_38;
      local_1e0 = local_38;
    }
    uVar3 = (undefined2)puVar10[2];
    FUN_0041f86a(&local_78,uVar7,param_7,param_8,uVar4,0,0,uVar12,uVar6);
    FUN_0041f86a(&local_68,extraout_r1_06,param_3,param_4,uVar5,0,0,uVar2,(uint)uVar1);
    local_48 = local_68;
    uStack_44 = uStack_64;
    local_40 = local_60 ^ 0x8000;
    local_58 = local_78;
    local_54 = uStack_74;
    local_50 = local_70;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    uVar12 = local_30 & 0x7fff;
    if (uVar12 < 0x7fff ||
        0x7fff - uVar12 <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if ((local_38 == 0 && uVar12 == 0x7fff) && local_34 == 0x80000000) {
        uStack_c4 = 0xc0000000;
        local_38 = 0;
        puVar10 = (uint *)&DAT_00433a18;
      }
      else {
        puVar10 = &local_38;
        local_38 = 0;
        uStack_c4 = 0;
        local_30 = local_30 & 0x8000;
      }
    }
    else {
      puVar10 = &local_38;
      uStack_c4 = local_34 | 0x40000000;
    }
  }
  local_108 = local_1e0;
  local_c8 = local_38;
  local_104 = local_1d4;
  uVar8 = (short)puVar10[2];
LAB_0041b8a2:
  param_1[4] = local_c8;
  param_1[5] = uStack_c4;
  *param_1 = local_108;
  param_1[1] = local_104;
  *(undefined2 *)(param_1 + 6) = uVar8;
  *(undefined2 *)(param_1 + 2) = uVar3;
  return;
}

