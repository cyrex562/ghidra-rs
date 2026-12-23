
void FUN_10017ba0(uint *param_1,uint *param_2)

{
  int iVar1;
  longlong lVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  undefined4 uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint *puVar18;
  uint uVar19;
  int iVar20;
  uint uVar21;
  bool bVar22;
  double dVar23;
  uint local_1e0;
  uint local_1dc;
  uint local_1a8 [7];
  uint uStack_18c;
  undefined4 local_188;
  undefined4 uStack_184;
  undefined4 local_180;
  undefined4 uStack_17c;
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 local_170;
  undefined4 uStack_16c;
  uint local_168 [7];
  uint local_14c;
  undefined4 uStack_148;
  undefined4 local_144;
  undefined4 uStack_140;
  undefined4 local_13c;
  uint local_138;
  uint uStack_134;
  uint uStack_130;
  uint uStack_12c;
  int local_128;
  int iStack_124;
  int local_120;
  undefined4 uStack_11c;
  undefined8 local_118;
  undefined4 uStack_110;
  undefined4 uStack_10c;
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
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  ulonglong local_70;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint uStack_5c;
  
  uVar9 = param_2[3];
  uVar13 = *param_2;
  uVar14 = param_2[1];
  local_78 = *(undefined8 *)param_2;
  uVar19 = param_2[2];
  local_70 = *(ulonglong *)(param_2 + 2);
  uVar17 = uVar9 & 0x7fffffff;
  if ((~uVar9 & 0x7fff0000) == 0) {
    if (0x7ffeffff < uVar17 &&
        (uint)(-uVar19 < (uint)(-uVar14 < (uint)(uVar13 == 0))) <= 0x7fff0000 - uVar17) {
      param_1[0] = 0;
      param_1[1] = 0;
      param_1[2] = 0;
      param_1[3] = 0x7fff8000;
      return;
    }
    if ((int)uVar9 < 0) {
      param_2 = (uint *)&DAT_1002cd60;
    }
    uVar9 = param_2[1];
    uVar13 = param_2[2];
    uVar14 = param_2[3];
    *param_1 = *param_2;
    param_1[1] = uVar9;
    param_1[2] = uVar13;
    param_1[3] = uVar14;
    return;
  }
  if (uVar17 < 0x7fff0000 ||
      0x7fff0000 - uVar17 < (uint)(-uVar19 < (uint)(-uVar14 < (uint)(uVar13 == 0)))) {
    if ((0x400d099f < uVar17) &&
       ((uVar17 != 0x400d09a0 || uVar14 != 0) || (uVar13 != 0 || uVar19 != 0))) {
      if ((int)uVar9 < 0) {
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
    if (uVar17 < 0x3f8d7155 &&
        (uint)(0x7652b82f < uVar19 ||
              uVar19 + 0x89ad47d1 <
              (uint)(0xe1777d0f < uVar14 || uVar14 + 0x1e8882f1 < (uint)(0xfda0d239 < uVar13))) <=
        uVar17 + 0xc0728eac) {
      puVar18 = &DAT_100328e8;
    }
    else {
      puVar18 = &DAT_100328f0;
      if ((uVar17 == 0x3f8d7154 && uVar14 == 0xe1777d0f) &&
          (uVar13 == 0xfda0d23a && uVar19 == 0x7652b82f)) {
        puVar18 = &DAT_100328e0;
      }
    }
  }
  else {
    puVar18 = &DAT_100328d8;
  }
  if ((~*puVar18 & 0x80000000) + (~puVar18[1] & 1) == 0) {
    local_88 = 0;
    uStack_80 = 0x3fff000000000000;
    FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
    *param_1 = local_68;
    param_1[1] = uStack_64;
    param_1[2] = local_60;
    param_1[3] = uStack_5c;
    return;
  }
  FUN_1001ef9c((undefined8 *)&local_128,0x40050000,uVar13,uVar14,uVar19,uVar9,0,0,0,0x40050000);
  FUN_1000e360((int *)&local_68,uStack_11c,local_128,iStack_124,local_120,uStack_11c);
  uVar19 = uStack_5c;
  uVar17 = local_60;
  uVar14 = uStack_64;
  uVar13 = local_68;
  uVar10 = (uStack_5c & 0x7fffffff) >> 0x10;
  uVar9 = 0;
  if (0x3ffe < uVar10) {
    if (uVar10 - 0x401e < 0xffffffe0 || uVar10 == 0x3ffe) {
      uVar9 = (int)uStack_5c >> 0x1f ^ 0x7fffffff;
    }
    else {
      uVar9 = 0x6f - (uStack_5c >> 0x10);
      local_14c = uStack_5c & 0xffff | 0x10000;
      uStack_148 = 0;
      uVar10 = (uVar9 & 0x7f) >> 5;
      local_13c = 0;
      uVar9 = uVar9 & 0x1f;
      local_144 = 0;
      uStack_140 = 0;
      local_168[4] = local_68;
      local_168[5] = uStack_64;
      local_168[6] = local_60;
      uVar9 = local_1a8[uVar10 + 0x14] >> uVar9 | (local_1a8[uVar10 + 0x15] << 1) << (uVar9 ^ 0x1f);
      if (0x7fffffff < uStack_5c) {
        uVar9 = -uVar9;
      }
    }
  }
  FUN_1001ef9c(&local_118,uVar9,local_68,uStack_64,local_60,uStack_5c,0,0,0,0x3ff90000);
  local_88 = *(undefined8 *)param_2;
  uStack_80 = *(undefined8 *)(param_2 + 2);
  local_70 = CONCAT44(uStack_10c,uStack_110) ^ 0x8000000000000000;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  uVar10 = uVar19 & 0x7fffffff;
  if (uVar10 < 0x7fff0000 ||
      0x7fff0000 - uVar10 < (uint)(-uVar17 < (uint)(-uVar14 < (uint)(uVar13 == 0)))) {
    if ((uVar13 != 0 || uVar17 != 0) || (uVar10 != 0x7fff0000 || uVar14 != 0)) {
      uStack_5c = uVar19 & 0x80000000;
      uVar17 = 0;
      local_68 = 0;
      uStack_64 = 0;
      goto LAB_10017e64;
    }
    uVar13 = 0;
    puVar18 = (uint *)&DAT_1002ce90;
    uVar14 = 0;
  }
  else {
    local_68 = uVar13;
    uStack_64 = uVar14;
    uStack_5c = uVar19 | 0x8000;
LAB_10017e64:
    puVar18 = &local_68;
    local_60 = uVar17;
    uVar13 = local_68;
    uVar14 = uStack_64;
  }
  local_70 = *(ulonglong *)(puVar18 + 2);
  local_78 = CONCAT44(uVar14,uVar13);
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  uVar19 = uStack_5c;
  uVar17 = local_60;
  uVar14 = uStack_64;
  uVar13 = local_68;
  uVar10 = uStack_5c & 0x7fffffff;
  if (uVar10 + 0xc3ff0000 < uVar10 + 0xbc010000) {
    local_1e0 = uStack_64 >> 0x1c | local_60 << 4;
    uVar10 = uStack_64 & 0xfffffff;
    local_1dc = uStack_5c << 4 | local_60 >> 0x1c;
    if (uVar10 < 0x8000000 || 0x8000000 - uVar10 < (uint)(local_68 == 0)) {
      local_1dc = local_1dc + 0x40000000;
      if (uVar10 == 0x8000000 && local_68 == 0) {
        uVar11 = uStack_64 >> 0x1c & 1;
        bVar22 = CARRY4(local_1e0,uVar11);
        local_1e0 = local_1e0 + uVar11;
        local_1dc = local_1dc + bVar22;
      }
      else {
      }
    }
    else {
      bVar22 = 0xfffffffe < local_1e0;
      local_1e0 = local_1e0 + 1;
      local_1dc = local_1dc + 0x40000000 + (uint)bVar22;
    }
  }
  else if (uVar10 < 0x7fff0000 ||
           0x7fff0000 - uVar10 < (uint)(-local_60 < (uint)(-uStack_64 < (uint)(local_68 == 0)))) {
    if (uVar10 < 0x43ff0000) {
      uVar11 = 0x3c01 - (uVar10 >> 0x10);
      if (uVar11 < 0x71) {
        uVar10 = (uVar10 >> 0x10) - 1;
        local_168[3] = uStack_5c & 0xffff | 0x10000;
        local_170 = 0;
        uStack_16c = 0;
        iVar20 = -(uVar10 >> 3 & 0xc);
        local_178 = 0;
        uStack_174 = 0;
        uVar10 = uVar10 & 0x1f;
        local_168[0] = local_68;
        local_168[1] = uStack_64;
        local_168[2] = local_60;
        uVar15 = *(uint *)((int)local_1a8 + iVar20 + 0x44);
        local_1a8[6] = local_60;
        uStack_18c = local_168[3];
        uVar16 = *(uint *)((int)local_1a8 + iVar20 + 0x48) |
                 *(uint *)((int)local_1a8 + iVar20 + 0x40);
        uVar21 = (uVar11 & 0x7f) >> 5;
        local_180 = 0;
        uStack_17c = 0;
        uVar11 = uVar11 & 0x1f;
        local_188 = 0;
        uStack_184 = 0;
        local_1a8[4] = local_68;
        local_1a8[5] = uStack_64;
        bVar22 = ((uVar15 | uVar16) >> 1) >> (uVar10 ^ 0x1f) != 0 ||
                 (uVar15 | *(uint *)((int)local_1a8 + iVar20 + 0x4c) | uVar16) << uVar10 != 0;
        uVar10 = uVar11 ^ 0x1f;
        iVar20 = (local_1a8[uVar21 + 5] << 1) << uVar10;
        uVar15 = (local_1a8[uVar21 + 7] << 1) << uVar10 | local_1a8[uVar21 + 6] >> uVar11;
        uVar10 = (local_1a8[uVar21 + 6] << 1) << uVar10 | local_1a8[uVar21 + 5] >> uVar11;
        local_1dc = (local_1a8[uVar21 + 7] >> uVar11) << 4 | uVar15 >> 0x1c;
        uVar16 = uVar10 >> 0x1c;
        local_1e0 = uVar16 | uVar15 << 4;
        uVar10 = uVar10 & 0xfffffff;
        if (uVar10 < 0x8000001 &&
            (uint)((local_1a8[uVar21 + 4] >> uVar11 != 0 || iVar20 != 0) || bVar22) <=
            uVar10 + 0xf8000000) {
          if (uVar10 != 0x8000000 ||
              ((local_1a8[uVar21 + 4] >> uVar11 != 0 || iVar20 != 0) || bVar22)) goto LAB_10018084;
          uVar16 = uVar16 & 1;
          bVar22 = CARRY4(local_1e0,uVar16);
          local_1e0 = local_1e0 + uVar16;
        }
        else {
          bVar22 = 0xfffffffe < local_1e0;
          local_1e0 = local_1e0 + 1;
        }
        local_1dc = local_1dc + bVar22;
      }
      else {
        local_1e0 = 0;
        local_1dc = 0;
      }
    }
    else {
      local_1dc = 0x7ff00000;
      local_1e0 = 0;
    }
  }
  else {
    local_1e0 = uStack_64 >> 0x1c | local_60 << 4;
    uVar10 = (uStack_5c & 0x7fff) << 4 | local_60 >> 0x1c | 0x7ff80000;
    local_1dc = uVar10;
  }
LAB_10018084:
  FUN_1001ef9c((undefined8 *)&local_108,uVar10,local_68,uStack_64,local_60,uStack_5c,local_68,
               uStack_64,local_60,uStack_5c);
  FUN_1001ef9c(&local_f8,0xfc588b0c,uVar13,uVar14,uVar17,uVar19,0xd369c582,0x686ccf95,0xfc588b0c,
               0x3feeffcb);
  local_78 = local_f8;
  local_70 = uStack_f0;
  local_88 = 0x76f5c0688f025e23;
  uStack_80 = 0x3ff2430912f86c78;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  uVar3 = CONCAT44(uStack_64,local_68);
  uVar6 = CONCAT44(uStack_5c,local_60);
  FUN_1001ef9c(&local_e8,0xfe78a673,uVar13,uVar14,uVar17,uVar19,0x96ac539b,0x110717f6,0xfe78a673,
               0x3ff55d87);
  local_78 = local_e8;
  local_70 = uStack_e0;
  local_88 = 0x729ccbbe084b8110;
  uStack_80 = 0x3ff83b2ab6fba4e7;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  uVar4 = CONCAT44(uStack_64,local_68);
  uVar7 = CONCAT44(uStack_5c,local_60);
  FUN_1001ef9c(&local_d8,0x8d704a0b,uVar13,uVar14,uVar17,uVar19,0x2bb32bde,0xf8b33a76,0x8d704a0b,
               0x3ffac6b0);
  local_78 = local_d8;
  local_70 = uStack_d0;
  local_88 = 0xea86f16b06ec9740;
  uStack_80 = 0x3ffcebfbdff82c58;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  dVar23 = (double)CONCAT44(uVar19 & 0x80000000 | local_1dc,local_1e0);
  uVar5 = CONCAT44(uStack_64,local_68);
  uVar8 = CONCAT44(uStack_5c,local_60);
  dVar23 = dVar23 * 1.017808600923766e-07 + 1.321548679014168e-06 +
           dVar23 * dVar23 * (dVar23 * 4.445540987582123e-10 + 7.0549159308426e-09);
  uVar10 = (uint)((ulonglong)dVar23 >> 0x20);
  uVar16 = SUB84(dVar23,0);
  uVar11 = uVar10 & 0x7fffffff;
  if (uVar11 - 0x100000 < 0x7fe00000) {
    uVar11 = (uVar11 >> 4) + 0x3c000000;
  }
  else {
    if (uVar11 < 0x7ff00000) {
      uVar15 = 0;
      if (uVar16 == 0 && ((ulonglong)dVar23 & 0x7fffffff00000000) == 0) {
        lVar2 = 0;
        uVar11 = 0;
      }
      else {
        local_1a8[0] = uVar16;
        local_1a8[1] = uVar11;
        iVar20 = LZCOUNT(uVar16) + 0x20;
        local_1a8[2] = 0;
        local_1a8[3] = 0;
        if (((ulonglong)dVar23 & 0x7fffffff00000000) != 0) {
          iVar20 = LZCOUNT(uVar11);
        }
        uVar15 = iVar20 + 0x31U & 0x1f;
        iVar1 = -(iVar20 + 0x31U >> 3 & 0xc);
        uVar11 = uVar15 ^ 0x1f;
        uVar21 = *(uint *)((int)local_1a8 + iVar1 + 8);
        uVar16 = *(uint *)((int)local_1a8 + iVar1 + 4);
        lVar2 = CONCAT44((uVar16 >> 1) >> uVar11 | uVar21 << uVar15,
                         uVar16 << uVar15 | (*(uint *)((int)local_1a8 + iVar1) >> 1) >> uVar11);
        uVar11 = ((uVar21 >> 1) >> uVar11 | *(int *)((int)local_1a8 + iVar1 + 0xc) << uVar15) ^
                 0x10000 | (0x3c01 - (iVar20 + 0x75U & 0x7f)) * 0x10000;
        uVar15 = *(uint *)((int)local_1a8 + iVar1) << uVar15;
      }
      goto LAB_1001823c;
    }
    uVar11 = uVar11 >> 4 | 0x7fff0000;
  }
  lVar2 = (longlong)dVar23 << 0x1c;
  uVar15 = 0;
LAB_1001823c:
  uVar12 = (undefined4)((ulonglong)lVar2 >> 0x20);
  FUN_1001ef9c(local_c8,uVar12,local_108,local_104,local_100,local_fc,uVar15,(uint)lVar2,uVar12,
               uVar10 & 0x80000000 | uVar11);
  local_88 = uVar3;
  uStack_80 = uVar6;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_1001ef9c(local_b8,uStack_64,local_108,local_104,local_100,local_fc,local_68,uStack_64,local_60
               ,uStack_5c);
  local_88 = uVar4;
  uStack_80 = uVar7;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_1001ef9c(local_a8,uStack_64,local_108,local_104,local_100,local_fc,local_68,uStack_64,local_60
               ,uStack_5c);
  local_88 = uVar5;
  uStack_80 = uVar8;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_1001ef9c(&local_98,uStack_64,uVar13,uVar14,uVar17,uVar19,local_68,uStack_64,local_60,uStack_5c
              );
  local_78 = local_98;
  local_70 = uStack_90;
  local_88 = 0xf35793c7673007e6;
  uStack_80 = 0x3ffe62e42fefa39e;
  FUN_10020020(&local_68,(uint *)&local_88,(uint *)&local_78);
  FUN_1001ef9c((undefined8 *)&local_68,uStack_64,uVar13,uVar14,uVar17,uVar19,local_68,uStack_64,
               local_60,uStack_5c);
  FUN_10018490((undefined8 *)&local_138,uStack_5c,local_68,uStack_64,local_60,uStack_5c,uVar9 & 0x3f
               ,(int)uVar9 >> 6);
  *param_1 = local_138;
  param_1[1] = uStack_134;
  param_1[2] = uStack_130;
  param_1[3] = uStack_12c;
  return;
}

