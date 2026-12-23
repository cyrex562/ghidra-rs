
void FUN_00418ce0(uint *param_1,uint *param_2)

{
  int iVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  undefined4 uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint *puVar13;
  uint uVar14;
  uint uVar15;
  bool bVar16;
  double dVar17;
  uint local_208;
  uint local_204;
  uint local_1b8 [7];
  uint uStack_19c;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 local_190;
  undefined4 uStack_18c;
  undefined4 local_188;
  undefined4 uStack_184;
  undefined4 local_180;
  undefined4 uStack_17c;
  uint local_178 [7];
  uint uStack_15c;
  undefined4 local_158;
  undefined4 uStack_154;
  undefined4 local_150;
  undefined4 uStack_14c;
  uint local_148;
  uint uStack_144;
  uint uStack_140;
  uint uStack_13c;
  int local_138;
  int iStack_134;
  int local_130;
  undefined4 uStack_12c;
  undefined8 local_128;
  undefined4 uStack_120;
  undefined4 uStack_11c;
  undefined8 local_118 [2];
  uint local_108;
  uint local_104;
  uint local_100;
  uint local_fc;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8 [2];
  undefined8 local_b8 [2];
  undefined8 local_a8 [2];
  undefined8 local_98 [2];
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  ulonglong uStack_70;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint uStack_5c;
  
  uVar3 = param_2[3];
  uVar6 = *param_2;
  uVar7 = param_2[1];
  local_78 = *(undefined8 *)param_2;
  uVar15 = param_2[2];
  uStack_70 = *(ulonglong *)(param_2 + 2);
  uVar12 = uVar3 & 0x7fffffff;
  if ((~uVar3 & 0x7fff0000) == 0) {
    if (0x7ffeffff < uVar12 &&
        (uint)(-uVar15 < (uint)(-uVar7 < (uint)(uVar6 == 0))) <= 0x7fff0000 - uVar12) {
      param_1[0] = 0;
      param_1[1] = 0;
      param_1[2] = 0;
      param_1[3] = 0x7fff8000;
      return;
    }
    if ((int)uVar3 < 0) {
      param_2 = (uint *)&DAT_0042deb0;
    }
    uVar3 = param_2[1];
    uVar6 = param_2[2];
    uVar7 = param_2[3];
    *param_1 = *param_2;
    param_1[1] = uVar3;
    param_1[2] = uVar6;
    param_1[3] = uVar7;
    return;
  }
  if (uVar12 < 0x7fff0000 ||
      0x7fff0000 - uVar12 < (uint)(-uVar15 < (uint)(-uVar7 < (uint)(uVar6 == 0)))) {
    if ((0x400c76ff < uVar12) &&
       ((uVar12 != 0x400c7700 || uVar7 != 0) || (uVar6 != 0 || uVar15 != 0))) {
      if ((int)uVar3 < 0) {
        *param_1 = 0;
        param_1[1] = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
        param_1[2] = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
        param_1[3] = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
        return;
      }
      param_1[0] = 0;
      param_1[1] = 0;
      param_1[2] = 0;
      param_1[3] = 0x7fff0000;
      return;
    }
    if (uVar12 < 0x3f8d0000) {
      puVar13 = &DAT_00433a38;
    }
    else {
      puVar13 = &DAT_00433a40;
      if ((uVar12 == 0x3f8d0000 && uVar7 == 0) && (uVar6 == 0 && uVar15 == 0)) {
        puVar13 = &DAT_00433a30;
      }
    }
  }
  else {
    puVar13 = &DAT_00433a28;
  }
  if ((~*puVar13 & 0x80000000) + (~puVar13[1] & 1) == 0) {
    local_88 = 0;
    local_80 = 0x3fff000000000000;
    FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
    *param_1 = local_68;
    param_1[1] = uStack_64;
    param_1[2] = local_60;
    param_1[3] = uStack_5c;
    return;
  }
  FUN_0041f15c((undefined8 *)&local_138,0x40057154,uVar6,uVar7,uVar15,uVar3,0xfda0d23a,0xe1777d0f,
               0x7652b82f,0x40057154);
  FUN_0040e520((int *)&local_68,uStack_12c,local_138,iStack_134,local_130,uStack_12c);
  uVar12 = uStack_5c;
  uVar7 = local_60;
  uVar6 = uStack_64;
  uVar3 = local_68;
  uVar15 = (uStack_5c & 0x7fffffff) >> 0x10;
  if (uVar15 < 0x3fff) {
    uVar15 = 0;
  }
  else if (uVar15 - 0x401e < 0xffffffe0 || uVar15 == 0x3ffe) {
    uVar15 = (int)uStack_5c >> 0x1f ^ 0x7fffffff;
  }
  else {
    uVar15 = 0x6f - (uStack_5c >> 0x10);
    local_150 = 0;
    uStack_14c = 0;
    local_158 = 0;
    uStack_154 = 0;
    local_178[6] = local_60;
    uStack_15c = uStack_5c & 0xffff | 0x10000;
    uVar4 = (uVar15 & 0x7f) >> 5;
    local_178[4] = local_68;
    local_178[5] = uStack_64;
    uVar15 = uVar15 & 0x1f;
    uVar15 = (local_1b8[uVar4 + 0x15] << 1) << (uVar15 ^ 0x1f) | local_1b8[uVar4 + 0x14] >> uVar15;
    if (0x7fffffff < uStack_5c) {
      uVar15 = -uVar15;
    }
  }
  FUN_0041f15c(&local_128,0x2fefa39e,local_68,uStack_64,local_60,uStack_5c,0x67300000,0xf35793c7,
               0x2fefa39e,0x3ff862e4);
  local_88 = *(undefined8 *)param_2;
  local_80 = *(undefined8 *)(param_2 + 2);
  uStack_70 = CONCAT44(uStack_11c,uStack_120) ^ 0x8000000000000000;
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_0041f15c(local_118,0x57a079a1,uVar3,uVar6,uVar7,uVar12,0x16c5068c,0x93394c5b,0x57a079a1,
               0xbf92f97b);
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  uVar12 = uStack_5c;
  uVar7 = local_60;
  uVar6 = uStack_64;
  uVar3 = local_68;
  uVar4 = uStack_5c & 0x7fffffff;
  if (uVar4 + 0xc3ff0000 < uVar4 + 0xbc010000) {
    local_208 = uStack_64 >> 0x1c | local_60 << 4;
    uVar4 = uStack_64 & 0xfffffff;
    local_204 = uStack_5c << 4 | local_60 >> 0x1c;
    if (uVar4 < 0x8000000 || 0x8000000 - uVar4 < (uint)(local_68 == 0)) {
      local_204 = local_204 + 0x40000000;
      if (uVar4 == 0x8000000 && local_68 == 0) {
        uVar14 = uStack_64 >> 0x1c & 1;
        bVar16 = CARRY4(local_208,uVar14);
        local_208 = local_208 + uVar14;
        local_204 = local_204 + bVar16;
      }
      else {
      }
    }
    else {
      bVar16 = 0xfffffffe < local_208;
      local_208 = local_208 + 1;
      local_204 = local_204 + 0x40000000 + (uint)bVar16;
    }
  }
  else if (uVar4 < 0x7fff0000 ||
           0x7fff0000 - uVar4 < (uint)(-local_60 < (uint)(-uStack_64 < (uint)(local_68 == 0)))) {
    if (uVar4 < 0x43ff0000) {
      uVar14 = 0x3c01 - (uVar4 >> 0x10);
      if (uVar14 < 0x71) {
        uVar4 = (uVar4 >> 0x10) - 1;
        local_178[3] = uStack_5c & 0xffff | 0x10000;
        local_180 = 0;
        uStack_17c = 0;
        local_188 = 0;
        uStack_184 = 0;
        iVar9 = -(uVar4 >> 3 & 0xc);
        local_178[0] = local_68;
        local_178[1] = uStack_64;
        uVar4 = uVar4 & 0x1f;
        local_178[2] = local_60;
        uVar10 = *(uint *)((int)local_1b8 + iVar9 + 0x44);
        local_1b8[6] = local_60;
        uStack_19c = local_178[3];
        uVar8 = *(uint *)((int)local_1b8 + iVar9 + 0x48) | *(uint *)((int)local_1b8 + iVar9 + 0x40);
        uVar11 = (uVar14 & 0x7f) >> 5;
        local_190 = 0;
        uStack_18c = 0;
        local_198 = 0;
        uStack_194 = 0;
        local_1b8[4] = local_68;
        local_1b8[5] = uStack_64;
        bVar16 = ((uVar10 | uVar8) >> 1) >> (uVar4 ^ 0x1f) != 0 ||
                 (uVar10 | *(uint *)((int)local_1b8 + iVar9 + 0x4c) | uVar8) << uVar4 != 0;
        uVar14 = uVar14 & 0x1f;
        uVar4 = uVar14 ^ 0x1f;
        iVar9 = (local_1b8[uVar11 + 5] << 1) << uVar4;
        uVar10 = (local_1b8[uVar11 + 7] << 1) << uVar4 | local_1b8[uVar11 + 6] >> uVar14;
        uVar4 = (local_1b8[uVar11 + 6] << 1) << uVar4 | local_1b8[uVar11 + 5] >> uVar14;
        local_204 = (local_1b8[uVar11 + 7] >> uVar14) << 4 | uVar10 >> 0x1c;
        uVar8 = uVar4 >> 0x1c;
        local_208 = uVar8 | uVar10 << 4;
        uVar4 = uVar4 & 0xfffffff;
        if (uVar4 < 0x8000001 &&
            (uint)((local_1b8[uVar11 + 4] >> uVar14 != 0 || iVar9 != 0) || bVar16) <=
            uVar4 + 0xf8000000) {
          if (!(uVar4 != 0x8000000 ||
               ((local_1b8[uVar11 + 4] >> uVar14 != 0 || iVar9 != 0) || bVar16))) {
            uVar8 = uVar8 & 1;
            bVar16 = CARRY4(local_208,uVar8);
            local_208 = local_208 + uVar8;
            local_204 = local_204 + bVar16;
          }
        }
        else {
          bVar16 = 0xfffffffe < local_208;
          local_208 = local_208 + 1;
          local_204 = local_204 + bVar16;
        }
      }
      else {
        uVar4 = 0;
        local_208 = 0;
        local_204 = 0;
      }
    }
    else {
      local_204 = 0x7ff00000;
      local_208 = 0;
    }
  }
  else {
    local_208 = uStack_64 >> 0x1c | local_60 << 4;
    uVar4 = (uStack_5c & 0x7fff) << 4 | local_60 >> 0x1c | 0x7ff80000;
    local_204 = uVar4;
  }
  FUN_0041f15c((undefined8 *)&local_108,uVar4,local_68,uStack_64,local_60,uStack_5c,local_68,
               uStack_64,local_60,uStack_5c);
  FUN_0041f15c(&local_f8,0x1a01a01,uVar3,uVar6,uVar7,uVar12,0x1c7709dc,0xa01b002f,0x1a01a01,
               0x3ff2a01a);
  local_78 = local_f8;
  uStack_70 = uStack_f0;
  local_88 = 0x6c17884f18399451;
  local_80 = 0x3ff56c16c16c16c1;
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_0041f15c(&local_e8,0x11111111,uVar3,uVar6,uVar7,uVar12,0xf813d2c,0x11111111,0x11111111,
               0x3ff81111);
  local_78 = local_e8;
  uStack_70 = uStack_e0;
  local_88 = 0x5555555553d71c43;
  local_80 = 0x3ffa555555555555;
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_0041f15c(&local_d8,0x55555555,uVar3,uVar6,uVar7,uVar12,0x55555558,0x55555555,0x55555555,
               0x3ffc5555);
  local_78 = local_d8;
  uStack_70 = uStack_d0;
  local_88 = 1;
  local_80 = 0x3ffe000000000000;
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  dVar17 = (double)CONCAT44(uVar12 & 0x80000000 | local_204,local_208);
  dVar17 = dVar17 * 2.7557319223981314e-06 + 2.4801587301583375e-05 +
           dVar17 * dVar17 * (dVar17 * 2.505212251285768e-08 + 2.7557334529014434e-07);
  uVar3 = (uint)((ulonglong)dVar17 >> 0x20);
  uVar7 = SUB84(dVar17,0);
  uVar6 = uVar3 & 0x7fffffff;
  if (uVar6 - 0x100000 < 0x7fe00000) {
    uVar6 = (uVar6 >> 4) + 0x3c000000;
  }
  else {
    if (uVar6 < 0x7ff00000) {
      uVar12 = 0;
      if (uVar7 == 0 && ((ulonglong)dVar17 & 0x7fffffff00000000) == 0) {
        lVar2 = 0;
        uVar6 = 0;
      }
      else {
        local_1b8[0] = uVar7;
        local_1b8[1] = uVar6;
        local_1b8[2] = 0;
        local_1b8[3] = 0;
        iVar9 = LZCOUNT(uVar7) + 0x20;
        if (((ulonglong)dVar17 & 0x7fffffff00000000) != 0) {
          iVar9 = LZCOUNT(uVar6);
        }
        uVar12 = iVar9 + 0x31U & 0x1f;
        iVar1 = -(iVar9 + 0x31U >> 3 & 0xc);
        uVar6 = uVar12 ^ 0x1f;
        uVar4 = *(uint *)((int)local_1b8 + iVar1 + 8);
        uVar7 = *(uint *)((int)local_1b8 + iVar1 + 4);
        lVar2 = CONCAT44((uVar7 >> 1) >> uVar6 | uVar4 << uVar12,
                         uVar7 << uVar12 | (*(uint *)((int)local_1b8 + iVar1) >> 1) >> uVar6);
        uVar6 = (*(int *)((int)local_1b8 + iVar1 + 0xc) << uVar12 | (uVar4 >> 1) >> uVar6) ^ 0x10000
                | (0x3c01 - (iVar9 + 0x75U & 0x7f)) * 0x10000;
        uVar12 = *(uint *)((int)local_1b8 + iVar1) << uVar12;
      }
      goto LAB_0041932e;
    }
    uVar6 = uVar6 >> 4 | 0x7fff0000;
  }
  lVar2 = (longlong)dVar17 << 0x1c;
  uVar12 = 0;
LAB_0041932e:
  uVar5 = (undefined4)((ulonglong)lVar2 >> 0x20);
  FUN_0041f15c(local_c8,uVar5,local_108,local_104,local_100,local_fc,uVar12,(uint)lVar2,uVar5,
               uVar3 & 0x80000000 | uVar6);
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_0041f15c(local_b8,uStack_64,local_108,local_104,local_100,local_fc,local_68,uStack_64,local_60
               ,uStack_5c);
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_0041f15c(local_a8,uStack_64,local_108,local_104,local_100,local_fc,local_68,uStack_64,local_60
               ,uStack_5c);
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_0041f15c(local_98,uStack_64,local_108,local_104,local_100,local_fc,local_68,uStack_64,local_60
               ,uStack_5c);
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_004201e0(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_00418650((undefined8 *)&local_148,uStack_5c,local_68,uStack_64,local_60,uStack_5c,
               uVar15 & 0x3f,(int)uVar15 >> 6);
  *param_1 = local_148;
  param_1[1] = uStack_144;
  param_1[2] = uStack_140;
  param_1[3] = uStack_13c;
  return;
}

