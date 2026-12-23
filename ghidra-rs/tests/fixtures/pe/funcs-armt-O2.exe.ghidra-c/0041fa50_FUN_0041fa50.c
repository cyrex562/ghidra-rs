
void FUN_0041fa50(uint *param_1,uint *param_2,uint *param_3)

{
  ulonglong uVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  bool bVar14;
  uint local_14c;
  uint local_148 [4];
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 local_130;
  undefined4 uStack_12c;
  undefined4 local_128;
  undefined4 uStack_124;
  undefined4 local_120;
  undefined4 uStack_11c;
  uint local_118 [7];
  uint local_fc;
  undefined4 local_f8;
  undefined4 uStack_f4;
  undefined4 local_f0;
  undefined4 uStack_ec;
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 local_e0;
  undefined4 uStack_dc;
  uint local_d8 [23];
  uint uStack_7c;
  uint local_78;
  uint uStack_74;
  uint uStack_70;
  uint uStack_6c;
  uint local_68 [3];
  uint local_5c;
  uint local_58 [4];
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint uStack_34;
  uint uStack_30;
  uint uStack_2c;
  
  uVar13 = (uint)*(undefined8 *)param_2;
  uVar5 = (uint)((ulonglong)*(undefined8 *)param_2 >> 0x20);
  uVar1 = *(ulonglong *)(param_2 + 2);
  uVar8 = (uint)uVar1;
  uVar11 = (uint)(uVar1 >> 0x20);
  local_78 = *param_3;
  uStack_74 = param_3[1];
  uStack_70 = param_3[2];
  uVar4 = param_3[3];
  uVar7 = uVar11 & 0x7fffffff;
  uVar12 = uVar4 & 0x7fffffff;
  if ((uVar7 + 0x80010000 < 0x80010001 &&
       (uVar8 != 0 || uVar8 < (uVar5 != 0 || uVar5 < (uVar13 != 0))) <= uVar7) ||
     (uVar12 + 0x80010000 < 0x80010001 &&
      (uStack_70 != 0 || uStack_70 < (uStack_74 != 0 || uStack_74 < (local_78 != 0))) <= uVar12)) {
    if (0x7ffeffff < uVar7 &&
        (uint)(-uVar8 < (uint)(-uVar5 < (uint)(uVar13 == 0))) <= 0x7fff0000 - uVar7) {
      local_d8[0x14] = *param_2;
      local_d8[0x15] = param_2[1];
      local_d8[0x16] = param_2[2];
      uStack_7c = uVar11 | 0x8000;
      puVar6 = local_148 + 0x30;
      goto LAB_0041fff8;
    }
    if (0x7ffeffff < uVar12 &&
        (uint)(-uStack_70 < (uint)(-uStack_74 < (uint)(local_78 == 0))) <= 0x7fff0000 - uVar12) {
      uStack_6c = uVar4 | 0x8000;
      puVar6 = &local_78;
      goto LAB_0041fff8;
    }
    if ((uVar7 == 0x7fff0000 && uVar5 == 0) && (uVar13 == 0 && uVar8 == 0)) {
      if ((uVar13 == local_78 && uStack_70 == uVar8) &&
          (uStack_74 == uVar5 && (uVar4 ^ uVar11) == 0x80000000)) {
        param_2 = (uint *)&DAT_0042cf58;
      }
      puVar6 = param_2;
      goto LAB_0041fff8;
    }
    puVar6 = param_3;
    if ((uVar12 == 0x7fff0000 && uStack_74 == 0) && (local_78 == 0 && uStack_70 == 0))
    goto LAB_0041fff8;
    if ((uVar5 == 0 && (uVar1 & 0x7fffffff00000000) == 0) && (uVar13 == 0 && uVar8 == 0)) {
      puVar6 = param_3;
      if ((uStack_74 == 0 && uVar12 == 0) && (local_78 == 0 && uStack_70 == 0)) {
        local_68[2] = uStack_70 & uVar8;
        local_68[0] = 0;
        local_68[1] = 0;
        local_5c = uVar4 & uVar11;
        puVar6 = local_68;
      }
      goto LAB_0041fff8;
    }
    puVar6 = param_2;
    if ((uStack_74 == 0 && uVar12 == 0) && (local_78 == 0 && uStack_70 == 0)) goto LAB_0041fff8;
  }
  bVar14 = (uint)(uStack_70 < uVar8 ||
                 uVar8 - uStack_70 <
                 (uint)(uStack_74 < uVar5 || uVar5 - uStack_74 < (uint)(local_78 <= uVar13))) <=
           uVar7 - uVar12;
  uVar9 = uVar4;
  local_d8[0x10] = uVar13;
  local_d8[0x11] = uVar5;
  local_d8[0x12] = uVar8;
  if (uVar7 <= uVar12 && bVar14) {
    uVar9 = uVar11;
    local_d8[0x10] = local_78;
    local_d8[0x11] = uStack_74;
    local_78 = uVar13;
    local_d8[0x12] = uStack_70;
    uStack_74 = uVar5;
    uStack_70 = uVar8;
  }
  local_d8[0xb] = uVar9 & 0xffff;
  uVar5 = (uVar9 & 0x7fffffff) >> 0x10;
  uVar13 = uVar11;
  if (uVar7 <= uVar12 && bVar14) {
    uVar13 = uVar4;
  }
  local_d8[0x13] = uVar13 & 0xffff;
  local_14c = (uVar13 & 0x7fffffff) >> 0x10;
  if (local_14c == 0) {
    local_d8[0xe] = 0;
    local_d8[0xf] = 0;
    local_d8[0xc] = 0;
    local_d8[0xd] = 0;
    iVar3 = LZCOUNT(local_d8[0x12]) + 0x20;
    iVar2 = LZCOUNT(local_d8[0x10]) + 0x20;
    if (local_d8[0x13] != 0) {
      iVar3 = LZCOUNT(local_d8[0x13]);
    }
    if (local_d8[0x11] != 0) {
      iVar2 = LZCOUNT(local_d8[0x11]);
    }
    if (local_d8[0x12] == 0 && local_d8[0x13] == 0) {
      iVar3 = iVar2 + 0x40;
    }
    uVar10 = iVar3 - 0xf;
    uVar8 = uVar10 & 0x1f;
    iVar2 = -(uVar10 >> 3 & 0xc);
    uVar9 = *(uint *)((int)local_148 + iVar2 + 0xb4);
    uVar7 = *(uint *)((int)local_148 + iVar2 + 0xb8);
    local_d8[0x10] = *(uint *)((int)local_148 + iVar2 + 0xb0);
    uVar12 = uVar8 ^ 0x1f;
    local_d8[0x13] = *(int *)((int)local_148 + iVar2 + 0xbc) << uVar8 | (uVar7 >> 1) >> uVar12;
    local_d8[0x12] = uVar7 << uVar8 | (uVar9 >> 1) >> uVar12;
    local_d8[0x11] = uVar9 << uVar8 | (local_d8[0x10] >> 1) >> uVar12;
    local_d8[0x10] = local_d8[0x10] << uVar8;
    local_14c = 1 - (uVar10 & 0xff);
  }
  if (uVar5 == 0) {
    local_d8[8] = local_78;
    local_d8[6] = 0;
    local_d8[7] = 0;
    local_d8[4] = 0;
    local_d8[5] = 0;
    iVar2 = LZCOUNT(uStack_70) + 0x20;
    local_d8[9] = uStack_74;
    local_d8[10] = uStack_70;
    iVar3 = LZCOUNT(local_78) + 0x20;
    if (local_d8[0xb] != 0) {
      iVar2 = LZCOUNT(local_d8[0xb]);
    }
    if (uStack_74 != 0) {
      iVar3 = LZCOUNT(uStack_74);
    }
    if (uStack_70 == 0 && local_d8[0xb] == 0) {
      iVar2 = iVar3 + 0x40;
    }
    uVar7 = iVar2 - 0xf;
    uVar8 = uVar7 & 0x1f;
    iVar2 = -(uVar7 >> 3 & 0xc);
    uVar9 = uVar8 ^ 0x1f;
    local_78 = *(uint *)((int)local_148 + iVar2 + 0x90);
    uVar12 = *(uint *)((int)local_148 + iVar2 + 0x94);
    uVar5 = *(uint *)((int)local_148 + iVar2 + 0x98);
    local_d8[0xb] = *(int *)((int)local_148 + iVar2 + 0x9c) << uVar8 | (uVar5 >> 1) >> uVar9;
    uStack_70 = uVar5 << uVar8 | (uVar12 >> 1) >> uVar9;
    uStack_74 = uVar12 << uVar8 | (local_78 >> 1) >> uVar9;
    local_78 = local_78 << uVar8;
    uVar5 = 1 - (uVar7 & 0xff);
  }
  local_d8[1] = uStack_74 << 3 | local_78 >> 0x1d;
  local_d8[0] = local_78 << 3;
  local_d8[2] = uStack_70 << 3 | uStack_74 >> 0x1d;
  local_d8[3] = local_d8[0xb] << 3 | uStack_70 >> 0x1d | 0x80000;
  if (local_14c == uVar5) {
    uVar7 = local_d8[1];
  }
  else {
    uVar5 = local_14c - uVar5;
    uVar7 = 0;
    if (uVar5 < 0x80) {
      local_e0 = 0;
      uStack_dc = 0;
      local_e8 = 0;
      uStack_e4 = 0;
      local_f0 = 0;
      uStack_ec = 0;
      local_f8 = 0;
      uStack_f4 = 0;
      iVar2 = -(-uVar5 >> 3 & 0xc);
      uVar8 = *(uint *)((int)local_148 + iVar2 + 0x74);
      local_fc = local_d8[3];
      uVar7 = *(uint *)((int)local_148 + iVar2 + 0x78) | *(uint *)((int)local_148 + iVar2 + 0x70);
      local_118[4] = local_d8[0];
      local_118[5] = local_d8[1];
      local_118[6] = local_d8[2];
      uVar9 = (uVar5 & 0x7f) >> 5;
      uVar12 = -uVar5 & 0x1f;
      uVar5 = uVar5 & 0x1f;
      uVar10 = uVar5 ^ 0x1f;
      local_d8[0] = (local_148[uVar9 + 0x11] << 1) << uVar10 | local_148[uVar9 + 0x10] >> uVar5 |
                    (uint)((uVar7 | *(uint *)((int)local_148 + iVar2 + 0x7c) | uVar8) << uVar12 != 0
                          || ((uVar8 | uVar7) >> 1) >> (uVar12 ^ 0x1f) != 0);
      local_d8[2] = local_148[uVar9 + 0x12] >> uVar5 | (local_148[uVar9 + 0x13] << 1) << uVar10;
      uVar7 = (local_148[uVar9 + 0x12] << 1) << uVar10 | local_148[uVar9 + 0x11] >> uVar5;
      local_d8[3] = local_148[uVar9 + 0x13] >> uVar5;
    }
    else {
      local_d8[0] = 1;
      local_d8[2] = 0;
      local_d8[3] = 0;
    }
  }
  uVar5 = local_d8[0x12] << 3 | local_d8[0x11] >> 0x1d;
  uVar8 = local_d8[0x11] << 3 | local_d8[0x10] >> 0x1d;
  uVar12 = local_d8[0x13] << 3 | local_d8[0x12] >> 0x1d | 0x80000;
  uVar13 = uVar13 & 0x80000000;
  local_d8[0x10] = local_d8[0x10] * 8;
  if ((int)(uVar11 ^ uVar4) < 0) {
    local_118[0] = local_d8[0x10] - local_d8[0];
    bVar14 = uVar8 - uVar7 < (uint)(local_d8[0] <= local_d8[0x10]);
    local_118[1] = (uVar8 - uVar7) - (uint)(local_d8[0] > local_d8[0x10]);
    local_118[2] = (uVar5 - local_d8[2]) - (uint)(uVar7 >= uVar8 && !bVar14);
    local_118[3] = (uVar12 - local_d8[3]) -
                   (uint)(uVar5 <= local_d8[2] &&
                         (uint)(uVar7 < uVar8 || bVar14) <= uVar5 - local_d8[2]);
    if ((uVar12 == local_d8[3] && uVar8 == uVar7) &&
        (local_d8[0x10] == local_d8[0] && uVar5 == local_d8[2])) {
      puVar6 = (uint *)&DAT_0042ce28;
      goto LAB_0041fff8;
    }
    if (0x7ffff < local_118[3]) goto LAB_0041feea;
    local_120 = 0;
    uStack_11c = 0;
    local_128 = 0;
    uStack_124 = 0;
    iVar2 = LZCOUNT(local_118[2]) + 0x20;
    iVar3 = LZCOUNT(local_118[0]) + 0x20;
    if (local_118[3] != 0) {
      iVar2 = LZCOUNT(local_118[3]);
    }
    if (local_118[1] != 0) {
      iVar3 = LZCOUNT(local_118[1]);
    }
    if (local_118[2] == 0 && local_118[3] == 0) {
      iVar2 = iVar3 + 0x40;
    }
    uVar4 = iVar2 - 0xc;
    uVar5 = uVar4 & 0x1f;
    iVar2 = -(uVar4 >> 3 & 0xc);
    uVar12 = uVar5 ^ 0x1f;
    uVar7 = *(uint *)((int)local_148 + iVar2 + 0x30);
    uVar11 = *(uint *)((int)local_148 + iVar2 + 0x34);
    uVar8 = *(uint *)((int)local_148 + iVar2 + 0x38);
    local_118[3] = (uVar8 >> 1) >> uVar12 | *(int *)((int)local_148 + iVar2 + 0x3c) << uVar5;
    local_118[2] = uVar8 << uVar5 | (uVar11 >> 1) >> uVar12;
    local_118[0] = uVar7 << uVar5;
    local_118[1] = uVar11 << uVar5 | (uVar7 >> 1) >> uVar12;
    local_14c = local_14c - uVar4;
  }
  else {
    local_118[0] = local_d8[0x10] + local_d8[0];
    bVar14 = CARRY4(uVar8,uVar7) || CARRY4(uVar8 + uVar7,(uint)CARRY4(local_d8[0x10],local_d8[0]));
    local_118[1] = uVar8 + uVar7 + (uint)CARRY4(local_d8[0x10],local_d8[0]);
    local_118[2] = local_d8[2] + uVar5 + bVar14;
    local_118[3] = uVar12 + local_d8[3] +
                   (uint)(CARRY4(local_d8[2],uVar5) || CARRY4(local_d8[2] + uVar5,(uint)bVar14));
    if ((int)(local_118[3] * 0x800) < 0) {
      uVar4 = local_118[1] & 1;
      local_118[1] = local_118[1] >> 1 | local_118[2] * -0x80000000;
      local_118[0] = local_d8[0] & 1 | (uint)(uVar4 != 0) << 0x1f | local_118[0] >> 1;
      uVar4 = local_118[3] & 1;
      local_118[3] = local_118[3] >> 1;
      local_118[2] = (uint)(uVar4 != 0) << 0x1f | local_118[2] >> 1;
      local_14c = local_14c + 1;
    }
LAB_0041feea:
    if (0x7ffe < (int)local_14c) {
      local_58[2] = 0;
      local_58[0] = 0;
      local_58[1] = 0;
      local_58[3] = uVar13 | 0x7fff0000;
      puVar6 = local_58;
      goto LAB_0041fff8;
    }
  }
  if ((int)local_14c < 1) {
    local_148[0] = local_118[0];
    local_148[1] = local_118[1];
    local_130 = 0;
    uStack_12c = 0;
    local_138 = 0;
    uStack_134 = 0;
    local_148[2] = local_118[2];
    local_148[3] = local_118[3];
    uVar7 = (4 - local_14c & 0x7f) >> 5;
    uVar4 = 4 - local_14c & 0x1f;
    local_3c = local_148[uVar7 + 3] >> uVar4 | uVar13;
    uVar12 = uVar4 ^ 0x1f;
    local_40 = (local_148[uVar7 + 3] << 1) << uVar12 | local_148[uVar7 + 2] >> uVar4;
    local_44 = local_148[uVar7 + 1] >> uVar4 | (local_148[uVar7 + 2] << 1) << uVar12;
    local_48 = local_148[uVar7] >> uVar4 | (local_148[uVar7 + 1] << 1) << uVar12;
    puVar6 = &local_48;
  }
  else {
    uVar13 = local_118[3] >> 3 & 0xffff | local_14c << 0x10 | uVar13;
    uVar7 = local_118[2] >> 3 | local_118[3] << 0x1d;
    uVar4 = local_118[1] >> 3 | local_118[2] << 0x1d;
    uVar12 = local_118[0] >> 3 | local_118[1] << 0x1d;
    bVar14 = CARRY4(uVar4,(uint)(0xfffffffe < uVar12));
    uStack_2c = uVar13 + CARRY4(uVar7,(uint)bVar14);
    uStack_30 = uVar7 + bVar14;
    uStack_34 = uVar4 + (0xfffffffe < uVar12);
    local_38 = uVar12 + 1;
    if ((local_118[0] & 7) < 5) {
      uStack_2c = uVar13;
      uStack_30 = uVar7;
      uStack_34 = uVar4;
      local_38 = uVar12;
    }
    if ((local_118[0] & 7) == 4) {
      uVar5 = local_118[0] >> 3 & 1;
      local_38 = uVar5 + uVar12;
      bVar14 = CARRY4(uVar4,(uint)CARRY4(uVar5,uVar12));
      uStack_34 = uVar4 + CARRY4(uVar5,uVar12);
      uStack_30 = uVar7 + bVar14;
      uStack_2c = uVar13 + CARRY4(uVar7,(uint)bVar14);
    }
    puVar6 = &local_38;
  }
LAB_0041fff8:
  uVar4 = puVar6[1];
  uVar7 = puVar6[2];
  uVar12 = puVar6[3];
  *param_1 = *puVar6;
  param_1[1] = uVar4;
  param_1[2] = uVar7;
  param_1[3] = uVar12;
  return;
}

