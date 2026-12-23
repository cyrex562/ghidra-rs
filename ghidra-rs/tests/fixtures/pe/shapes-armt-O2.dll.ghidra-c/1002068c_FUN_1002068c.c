
void FUN_1002068c(undefined8 *param_1,uint *param_2,uint *param_3)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  undefined8 uVar13;
  uint local_148 [18];
  uint local_100;
  undefined4 local_fc;
  undefined4 uStack_f8;
  undefined4 local_f4;
  undefined4 uStack_f0;
  undefined4 local_ec;
  undefined4 uStack_e8;
  undefined4 local_e4;
  undefined4 uStack_e0;
  undefined4 local_dc;
  uint auStack_d8 [22];
  ushort local_80;
  uint local_78;
  uint local_74;
  ushort local_70;
  uint local_68 [2];
  ushort local_60;
  uint local_58 [2];
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  local_70 = (ushort)param_3[2];
  uVar1 = (uint)local_70;
  local_78 = *param_3;
  auStack_d8[9] = param_3[1];
  local_80 = (ushort)param_2[2];
  uVar5 = (uint)local_80;
  uVar2 = uVar1 & 0x7fff;
  auStack_d8[0x14] = *param_2;
  uVar12 = param_2[1];
  uVar6 = uVar5 & 0x7fff;
  uVar7 = (uVar6 - 0x7fff) - (uint)(uVar12 < 0x80000000) & 0xffff;
  if ((uVar7 < 0x8001 &&
       (uint)(0x80000000 < uVar12 + 0x80000000 || uVar12 < (auStack_d8[0x14] != 0)) <=
       uVar7 - 0x8000) ||
     (uVar7 = (uVar2 - 0x7fff) - (uint)(auStack_d8[9] < 0x80000000) & 0xffff,
     uVar7 < 0x8001 &&
     (uint)(0x80000000 < auStack_d8[9] + 0x80000000 || auStack_d8[9] < (local_78 != 0)) <=
     uVar7 - 0x8000)) {
    if (0x7ffe < uVar6 &&
        (uint)(uVar12 < 0x80000000 || 0x80000000 - uVar12 < (uint)(auStack_d8[0x14] == 0)) <=
        0x7fff - uVar6) {
      param_3 = local_148 + 0x30;
      auStack_d8[0x15] = uVar12 | 0x40000000;
      goto LAB_10020b8e;
    }
    if (0x7ffe < uVar2 &&
        (uint)(auStack_d8[9] < 0x80000000 || 0x80000000 - auStack_d8[9] < (uint)(local_78 == 0)) <=
        0x7fff - uVar2) {
      param_3 = &local_78;
      local_74 = auStack_d8[9] | 0x40000000;
      goto LAB_10020b8e;
    }
    if (uVar12 == 0x80000000 && (uVar6 == 0x7fff && auStack_d8[0x14] == 0)) {
      param_3 = param_2;
      if ((local_78 == auStack_d8[0x14] && (local_80 ^ local_70) == 0x8000) &&
          auStack_d8[9] == uVar12) {
        param_3 = (uint *)&DAT_100328c8;
      }
      goto LAB_10020b8e;
    }
    if (auStack_d8[9] == 0x80000000 && (uVar2 == 0x7fff && local_78 == 0)) goto LAB_10020b8e;
    if ((auStack_d8[0x14] == 0 && (local_80 & 0x7fff) == 0) && uVar12 == 0) {
      if (((local_70 & 0x7fff) == 0 && local_78 == 0) && auStack_d8[9] == 0) {
        local_68[0] = 0;
        local_68[1] = 0;
        param_3 = local_68;
        local_60 = local_70 & local_80;
      }
      goto LAB_10020b8e;
    }
    param_3 = param_2;
    if ((local_78 == 0 && (local_70 & 0x7fff) == 0) && auStack_d8[9] == 0) goto LAB_10020b8e;
  }
  uVar11 = 0;
  uVar7 = uVar5;
  auStack_d8[0x10] = auStack_d8[0x14];
  auStack_d8[0x11] = uVar12;
  if (uVar6 <= uVar2 &&
      (uint)(auStack_d8[9] < uVar12 || uVar12 - auStack_d8[9] < (uint)(local_78 <= auStack_d8[0x14])
            ) <= uVar6 - uVar2) {
    uVar7 = uVar1;
    uVar1 = uVar5;
    auStack_d8[0x10] = local_78;
    auStack_d8[0x11] = auStack_d8[9];
    local_78 = auStack_d8[0x14];
    auStack_d8[9] = uVar12;
  }
  uVar2 = uVar7 & 0x7fff;
  uVar1 = uVar1 & 0x7fff;
  if (uVar2 == 0) {
    uVar2 = LZCOUNT(auStack_d8[0x10]) + 0x20;
    auStack_d8[0x12] = 0;
    auStack_d8[0x13] = 0;
    auStack_d8[0xe] = 0;
    auStack_d8[0xf] = 0;
    auStack_d8[0xc] = 0;
    auStack_d8[0xd] = 0;
    if (auStack_d8[0x11] != 0) {
      uVar2 = LZCOUNT(auStack_d8[0x11]);
    }
    iVar4 = -(uVar2 >> 3 & 0xc);
    auStack_d8[0x10] = *(uint *)((int)local_148 + iVar4 + 0xb0);
    uVar6 = *(uint *)((int)local_148 + iVar4 + 0xb4);
    uVar5 = uVar2 & 0x1f;
    auStack_d8[0x11] = (auStack_d8[0x10] >> 1) >> (uVar5 ^ 0x1f) | uVar6 << uVar5;
    auStack_d8[0x10] = auStack_d8[0x10] << uVar5;
    uVar5 = (*(int *)((int)local_148 + iVar4 + 0xb8) << uVar5 | (uVar6 >> 1) >> (uVar5 ^ 0x1f)) &
            0xffff;
    uVar2 = 1 - uVar2;
  }
  else {
    uVar5 = 0;
  }
  if (uVar1 == 0) {
    auStack_d8[10] = 0;
    auStack_d8[0xb] = 0;
    auStack_d8[6] = 0;
    auStack_d8[7] = 0;
    auStack_d8[4] = 0;
    auStack_d8[5] = 0;
    uVar1 = LZCOUNT(local_78) + 0x20;
    auStack_d8[8] = local_78;
    if (auStack_d8[9] != 0) {
      uVar1 = LZCOUNT(auStack_d8[9]);
    }
    uVar6 = uVar1 & 0x1f;
    iVar4 = -(uVar1 >> 3 & 0xc);
    local_78 = *(uint *)((int)local_148 + iVar4 + 0x90);
    uVar12 = *(uint *)((int)local_148 + iVar4 + 0x94);
    auStack_d8[9] = uVar12 << uVar6 | (local_78 >> 1) >> (uVar6 ^ 0x1f);
    local_78 = local_78 << uVar6;
    uVar11 = (*(int *)((int)local_148 + iVar4 + 0x98) << uVar6 | (uVar12 >> 1) >> (uVar6 ^ 0x1f)) &
             0xffff;
    uVar1 = 1 - uVar1;
  }
  auStack_d8[1] = auStack_d8[9] << 3 | local_78 >> 0x1d;
  auStack_d8[0] = local_78 << 3;
  auStack_d8[2] = (uVar11 & 0x1fff) << 3 | auStack_d8[9] >> 0x1d | 4;
  if (uVar2 == uVar1) {
    uVar6 = auStack_d8[1];
  }
  else {
    uVar1 = uVar2 - uVar1;
    uVar6 = 0;
    if (uVar1 < 0x50) {
      local_e4 = 0;
      uStack_e0 = 0;
      local_dc = 0;
      local_ec = 0;
      uStack_e8 = 0;
      local_f4 = 0;
      uStack_f0 = 0;
      local_fc = 0;
      uStack_f8 = 0;
      local_148[0x10] = auStack_d8[0];
      local_148[0x11] = auStack_d8[1];
      iVar4 = -(0x50 - uVar1 >> 3 & 0xc);
      uVar11 = *(uint *)((int)local_148 + iVar4 + 0x70);
      uVar8 = *(uint *)((int)local_148 + iVar4 + 0x74);
      local_100 = auStack_d8[2];
      uVar6 = 0x50 - uVar1 & 0x1f;
      uVar12 = (uVar1 & 0x7f) >> 5;
      uVar1 = uVar1 & 0x1f;
      uVar9 = uVar1 ^ 0x1f;
      auStack_d8[0] =
           (uint)(((uVar11 | uVar8) << uVar6 != 0 ||
                  ((*(int *)((int)local_148 + iVar4 + 0x78) << uVar6 |
                   (uVar8 >> 1) >> (uVar6 ^ 0x1f)) & 0xffff) != 0) ||
                 (uVar11 >> 1) >> (uVar6 ^ 0x1f) != 0) |
           local_148[uVar12 + 0x10] >> uVar1 | (local_148[uVar12 + 0x11] << 1) << uVar9;
      uVar6 = (local_148[uVar12 + 0x12] << 1) << uVar9 | local_148[uVar12 + 0x11] >> uVar1;
      auStack_d8[2] =
           (local_148[uVar12 + 0x12] >> uVar1 | (local_148[uVar12 + 0x13] << 1) << uVar9) & 0xffff;
    }
    else {
      auStack_d8[0] = 1;
      auStack_d8[2] = 0;
    }
  }
  uVar5 = (uVar5 & 0x1fff) << 3 | auStack_d8[0x11] >> 0x1d | 4;
  uVar1 = auStack_d8[0x11] << 3 | auStack_d8[0x10] >> 0x1d;
  auStack_d8[0x10] = auStack_d8[0x10] * 8;
  if ((short)(local_80 ^ local_70) < 0 || (short)(local_80 ^ local_70) >> 0x1f < -1) {
    local_148[0xc] = auStack_d8[0x10] - auStack_d8[0];
    local_148[0xd] = (uVar1 - uVar6) - (uint)(auStack_d8[0] > auStack_d8[0x10]);
    uVar12 = (uVar5 - auStack_d8[2]) -
             (uint)(uVar1 <= uVar6 && (uint)(auStack_d8[0] <= auStack_d8[0x10]) <= uVar1 - uVar6);
    if ((auStack_d8[0x10] == auStack_d8[0] && uVar5 == auStack_d8[2]) && uVar1 == uVar6) {
      param_3 = (uint *)&DAT_1002cd70;
      goto LAB_10020b8e;
    }
    local_148[0xe] = uVar12 & 0xffff;
    if (3 < local_148[0xe]) goto LAB_10020aa2;
    local_148[10] = 0;
    local_148[0xb] = 0;
    local_148[8] = 0;
    local_148[9] = 0;
    iVar4 = LZCOUNT(local_148[0xc] >> 0x10 | local_148[0xd] * 0x10000) + 0x20;
    uVar1 = uVar12 * 0x10000 | local_148[0xd] >> 0x10;
    if (uVar1 != 0) {
      iVar4 = LZCOUNT(uVar1);
    }
    iVar10 = 0x40;
    if (local_148[0xc] * 0x10000 != 0) {
      iVar10 = LZCOUNT(local_148[0xc] * 0x10000);
    }
    if ((local_148[0xc] | local_148[0xd]) >> 0x10 == 0 &&
        (local_148[0xe] == 0 && (local_148[0xd] & 0xffff) == 0)) {
      iVar4 = iVar10 + 0x40;
    }
    uVar1 = iVar4 - 0xd;
    iVar4 = -(uVar1 >> 3 & 0xc);
    uVar5 = uVar1 & 0x1f;
    local_148[0xc] = *(uint *)((int)local_148 + iVar4 + 0x30);
    uVar6 = *(uint *)((int)local_148 + iVar4 + 0x34);
    uVar2 = uVar2 - uVar1;
    local_148[0xd] = (local_148[0xc] >> 1) >> (uVar5 ^ 0x1f) | uVar6 << uVar5;
    local_148[0xc] = local_148[0xc] << uVar5;
    local_148[0xe] =
         (*(int *)((int)local_148 + iVar4 + 0x38) << uVar5 | (uVar6 >> 1) >> (uVar5 ^ 0x1f)) &
         0xffff;
  }
  else {
    local_148[0xc] = auStack_d8[0x10] + auStack_d8[0];
    local_148[0xd] = uVar1 + uVar6 + (uint)CARRY4(auStack_d8[0x10],auStack_d8[0]);
    uVar1 = auStack_d8[2] + uVar5 +
            (uint)(CARRY4(uVar1,uVar6) ||
                  CARRY4(uVar1 + uVar6,(uint)CARRY4(auStack_d8[0x10],auStack_d8[0])));
    local_148[0xe] = uVar1 & 0xffff;
    if ((int)(uVar1 * 0x10000000) < 0) {
      uVar2 = uVar2 + 1;
      local_148[0xe] = local_148[0xe] >> 1;
      uVar5 = local_148[0xd] & 1;
      local_148[0xd] = local_148[0xd] >> 1 | uVar1 * -0x80000000;
      local_148[0xc] = (uint)(uVar5 != 0) << 0x1f | local_148[0xc] >> 1 | auStack_d8[0] & 1;
    }
LAB_10020aa2:
    if (0x7ffe < (int)uVar2) {
      local_58[1] = 0x80000000;
      local_58[0] = 0;
      local_50 = (ushort)uVar7 | 0x7fff;
      param_3 = local_58;
      goto LAB_10020b8e;
    }
  }
  uVar3 = (ushort)uVar7 & 0x8000;
  if ((int)uVar2 < 1) {
    local_148[2] = local_148[0xe];
    local_148[7] = 0;
    local_148[5] = 0;
    local_148[6] = 0;
    local_148[3] = 0;
    local_148[4] = 0;
    uVar5 = (4 - uVar2 & 0x7f) >> 5;
    local_148[0] = local_148[0xc];
    local_148[1] = local_148[0xd];
    uVar1 = 4 - uVar2 & 0x1f;
    uVar2 = uVar1 ^ 0x1f;
    local_44 = (local_148[uVar5 + 2] << 1) << uVar2 | local_148[uVar5 + 1] >> uVar1;
    local_48 = local_148[uVar5] >> uVar1 | (local_148[uVar5 + 1] << 1) << uVar2;
    local_40 = uVar3 | (ushort)(local_148[uVar5 + 2] >> uVar1) |
                       (ushort)((local_148[uVar5 + 3] << 1) << uVar2);
    param_3 = &local_48;
  }
  else {
    uVar3 = (ushort)uVar2 | uVar3;
    uVar2 = local_148[0xd] >> 3 | local_148[0xe] << 0x1d;
    uVar5 = local_148[0xc] >> 3 | local_148[0xd] << 0x1d;
    local_30 = uVar3 + CARRY4(uVar2,(uint)(0xfffffffe < uVar5));
    uVar1 = uVar2 + (0xfffffffe < uVar5);
    local_38 = uVar5 + 1;
    if ((local_148[0xc] & 7) < 5) {
      local_30 = uVar3;
      uVar1 = uVar2;
      local_38 = uVar5;
    }
    if ((local_148[0xc] & 7) == 4) {
      uVar6 = local_148[0xc] >> 3 & 1;
      local_38 = uVar6 + uVar5;
      uVar1 = uVar2 + CARRY4(uVar6,uVar5);
      local_30 = uVar3 + CARRY4(uVar2,(uint)CARRY4(uVar6,uVar5));
    }
    param_3 = &local_38;
    local_34 = uVar1 | 0x80000000;
  }
LAB_10020b8e:
  uVar13 = *(undefined8 *)(param_3 + 2);
  *param_1 = *(undefined8 *)param_3;
  param_1[1] = uVar13;
  return;
}

