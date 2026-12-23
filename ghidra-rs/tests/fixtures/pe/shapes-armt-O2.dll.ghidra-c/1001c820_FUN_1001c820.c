
void FUN_1001c820(int *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7,uint param_8,uint param_9,undefined4 param_10,
                 uint param_11,uint param_12,uint param_13,undefined4 param_14,uint param_15,
                 uint param_16,uint param_17)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  ushort uVar4;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  int *piVar5;
  uint uVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  uint uVar10;
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint local_140;
  uint local_138;
  uint local_130;
  uint local_12c;
  uint local_128;
  uint local_124;
  uint local_108;
  uint local_104;
  uint local_100;
  ushort local_fc;
  int local_f8;
  uint local_f4;
  uint local_f0;
  int local_ec;
  ushort local_e8;
  uint local_e0;
  int local_dc;
  ushort local_d8;
  uint local_d0;
  int iStack_cc;
  ushort local_c8;
  uint local_c0;
  int iStack_bc;
  ushort local_b8;
  uint local_b0;
  undefined4 uStack_ac;
  undefined2 local_a8;
  uint local_a0;
  undefined4 uStack_9c;
  ushort local_98;
  uint local_90;
  undefined4 uStack_8c;
  undefined2 local_88;
  uint local_80;
  undefined4 uStack_7c;
  undefined2 local_78;
  uint auStack_70 [2];
  int aiStack_68 [2];
  uint auStack_60 [2];
  uint local_58;
  int local_54;
  ushort local_50;
  uint local_48;
  int local_44;
  ushort local_40;
  int local_38;
  uint local_34;
  ushort local_30;
  
  local_f4 = param_13 & 0xffff;
  local_128 = param_5 & 0xffff;
  FUN_1001f6aa(&local_f0,param_5,param_3,param_4,local_128,0,param_11,param_12,local_f4);
  local_108 = param_17 & 0xffff;
  local_130 = param_9 & 0xffff;
  FUN_1001f6aa(&local_e0,param_9,param_7,param_8,local_130,0,param_15,param_16,local_108);
  local_12c = param_16;
  FUN_1001f6aa(&local_d0,param_16,param_3,param_4,local_128,0,param_15,param_16,local_108);
  local_124 = param_12;
  FUN_1001f6aa(&local_c0,param_12,param_7,param_8,local_130,0,param_11,param_12,local_f4);
  local_54 = local_ec;
  local_58 = local_f0;
  local_50 = local_e8;
  local_40 = local_d8 ^ 0x8000;
  local_44 = local_dc;
  local_48 = local_e0;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  uVar4 = local_30;
  uVar13 = local_34;
  local_f8 = local_38;
  local_fc = local_30;
  local_48 = local_c0;
  local_44 = iStack_bc;
  local_40 = local_b8;
  local_58 = local_d0;
  local_54 = iStack_cc;
  local_50 = local_c8;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  puVar8 = auStack_70;
  piVar5 = aiStack_68;
  puVar11 = auStack_60;
  uVar12 = local_34;
  iVar14 = local_38;
  if ((~uVar4 & 0x7fff) == 0) {
    if (((uVar13 == 0x80000000 && local_f8 == 0) || ((~local_30 & 0x7fff) != 0)) ||
       (local_34 == 0x80000000 && local_38 == 0)) {
      puVar11 = auStack_60;
      piVar5 = aiStack_68;
      puVar8 = auStack_70;
    }
    else {
      bVar1 = ((param_9 & 0x7fff) == 0x7fff && param_7 == 0) && param_8 == 0x80000000;
      bVar2 = ((param_5 & 0x7fff) == 0x7fff && param_3 == 0) && param_4 == 0x80000000;
      uVar6 = (uint)(bVar2 || bVar1);
      if (uVar6 == 0) {
        local_140 = param_8;
        local_138 = param_7;
        local_104 = param_3;
        local_100 = param_4;
      }
      else {
        local_130 = (int)(param_9 << 0x10) >> 0x1f & 0x8000;
        local_140 = 0;
        if (bVar1 || (bool)(~bVar2 & 1)) {
          local_130 = local_130 | 0x3fff;
          local_140 = 0x80000000;
        }
        local_100 = 0;
        if (bVar2) {
          local_100 = 0x80000000;
        }
        local_128 = (int)(param_5 << 0x10) >> 0x1f & 0x8000;
        if (bVar2) {
          local_128 = local_128 | 0x3fff;
        }
        bVar1 = (~param_13 & 0x7fff) == 0 && (param_12 != 0x80000000 || param_11 != 0);
        if (bVar1) {
          local_f4 = param_13 & 0x8000;
        }
        if (bVar1) {
          local_124 = 0;
          param_11 = 0;
        }
        local_104 = 0;
        if ((~param_17 & 0x7fff) == 0) {
          if (param_16 == 0x80000000 && param_15 == 0) {
            local_138 = 0;
          }
          else {
            local_108 = param_17 & 0x8000;
            param_15 = 0;
            local_138 = 0;
            local_12c = 0;
          }
        }
        else {
          local_138 = 0;
        }
      }
      uVar3 = local_138;
      uVar10 = local_12c ^ 0x80000000;
      uVar9 = local_108 & 0x7fff ^ 0x7fff;
      uVar7 = local_f4 & 0x7fff ^ 0x7fff;
      if ((uVar7 == 0 && param_11 == 0) && (local_124 ^ 0x80000000) == 0 ||
          (uVar9 == 0 && param_15 == 0) && uVar10 == 0) {
        bVar1 = (uVar7 == 0 && param_11 == 0) && (local_124 ^ 0x80000000) == 0;
        local_108 = (int)(local_108 << 0x10) >> 0x1f & 0x8000;
        local_12c = 0;
        if ((uVar9 == 0 && param_15 == 0) && uVar10 == 0 || (bool)(~bVar1 & 1)) {
          local_108 = local_108 | 0x3fff;
          local_12c = 0x80000000;
        }
        local_124 = 0;
        if (bVar1) {
          local_124 = 0x80000000;
        }
        param_11 = 0;
        local_f4 = (int)(local_f4 << 0x10) >> 0x1f & 0x8000;
        if (bVar1) {
          local_f4 = local_f4 | 0x3fff;
        }
        if ((~local_128 & 0x7fff) == 0 && (local_100 != 0x80000000 || local_104 != 0)) {
          local_128 = local_128 & 0x8000;
          local_100 = 0;
          local_104 = 0;
        }
        if (((~local_130 & 0x7fff) == 0) && (local_140 != 0x80000000 || local_138 != 0)) {
          local_130 = local_130 & 0x8000;
          local_138 = 0;
          local_140 = 0;
        }
        param_15 = 0;
        uVar6 = uVar3;
      }
      else if (uVar6 == 0) {
        if (((local_ec != -0x80000000 || ((local_e8 & 0x7fff) != 0x7fff || local_f0 != 0)) &&
            (((local_d8 & 0x7fff) != 0x7fff || local_e0 != 0) || local_dc != -0x80000000)) &&
           ((iStack_cc != -0x80000000 || ((local_c8 & 0x7fff) != 0x7fff || local_d0 != 0) &&
            (iStack_bc != -0x80000000 || ((local_b8 & 0x7fff) != 0x7fff || local_c0 != 0))))) {
          puVar8 = auStack_70;
          piVar5 = aiStack_68;
          puVar11 = auStack_60;
          goto LAB_1001cd6e;
        }
        if ((~local_130 & 0x7fff) == 0 && (local_140 != 0x80000000 || local_138 != 0)) {
          local_130 = local_130 & 0x8000;
          local_140 = 0;
          local_138 = 0;
        }
        if ((local_124 != 0x80000000 || param_11 != 0) && (local_f4 & 0x7fff) == 0x7fff) {
          local_f4 = local_f4 & 0x8000;
          param_11 = 0;
          local_124 = 0;
        }
        uVar6 = local_128;
        if ((~local_128 & 0x7fff) == 0 && (local_100 != 0x80000000 || local_104 != 0)) {
          uVar6 = local_128 & 0x8000;
          local_100 = 0;
          local_104 = 0;
        }
        if (((local_108 & 0x7fff) == 0x7fff) && (local_12c != 0x80000000 || param_15 != 0)) {
          local_108 = local_108 & 0x8000;
          param_15 = 0;
          local_12c = 0;
        }
        local_128 = uVar6;
      }
      else {
      }
      FUN_1001f6aa(&local_b0,uVar6,local_104,local_100,local_128,0,param_11,local_124,local_f4);
      FUN_1001f6aa(&local_a0,extraout_r1,local_138,local_140,local_130,0,param_15,local_12c,
                   local_108);
      local_48 = local_a0;
      local_44 = uStack_9c;
      local_40 = local_98 ^ 0x8000;
      local_58 = local_b0;
      local_54 = uStack_ac;
      local_50 = local_a8;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      if ((local_30 & 0x7fff) < 0x7fff ||
          0x7fff - (local_30 & 0x7fff) <
          (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
        if (local_34 == 0 && ((local_30 & 0x7fff) == 0 && local_38 == 0)) {
          uVar13 = 0xc0000000;
          local_f8 = 0;
          piVar5 = (int *)&DAT_100328c8;
        }
        else {
          piVar5 = &local_38;
          uVar13 = 0x80000000;
          local_30 = local_30 | 0x7fff;
          local_f8 = 0;
        }
      }
      else {
        local_f8 = local_38;
        uVar13 = local_34 | 0x40000000;
        piVar5 = &local_38;
      }
      local_fc = *(ushort *)(piVar5 + 2);
      FUN_1001f6aa(&local_90,local_128,local_104,local_100,local_128,0,param_15,local_12c,local_108)
      ;
      FUN_1001f6aa(&local_80,extraout_r1_00,local_138,local_140,local_130,0,param_11,local_124,
                   local_f4);
      local_48 = local_80;
      local_44 = uStack_7c;
      local_40 = local_78;
      local_58 = local_90;
      local_54 = uStack_8c;
      local_50 = local_88;
      FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
      if ((local_30 & 0x7fff) < 0x7fff ||
          0x7fff - (local_30 & 0x7fff) <
          (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
        if ((local_38 == 0 && (local_30 & 0x7fff) == 0) && local_34 == 0) {
          uVar12 = 0xc0000000;
          local_38 = 0;
          piVar5 = (int *)&DAT_100328c8;
        }
        else {
          piVar5 = &local_38;
          local_38 = 0;
          uVar12 = 0x80000000;
          local_30 = local_30 | 0x7fff;
        }
      }
      else {
        piVar5 = &local_38;
        uVar12 = local_34 | 0x40000000;
      }
      puVar8 = &local_58;
      local_30 = *(ushort *)(piVar5 + 2);
      piVar5 = &local_38;
      puVar11 = &local_48;
      iVar14 = local_38;
    }
  }
LAB_1001cd6e:
  *(ushort *)puVar11 = local_fc;
  *(ushort *)puVar8 = local_30;
  *piVar5 = iVar14;
  piVar5[1] = uVar12;
  param_1[4] = iVar14;
  param_1[5] = uVar12;
  *param_1 = local_f8;
  param_1[1] = uVar13;
  *(ushort *)(param_1 + 6) = local_30;
  *(ushort *)(param_1 + 2) = local_fc;
  return;
}

