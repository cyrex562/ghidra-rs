
void add_f128(f128 a,f128 b)

{
  bool bVar1;
  ulonglong uVar2;
  byte bVar3;
  uint *in_r0;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint *in_r1;
  uint uVar8;
  int iVar9;
  uint *in_r2;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  bool bVar15;
  uint local_160;
  uint local_158;
  uint local_148 [4];
  undefined4 local_138;
  undefined4 local_134;
  undefined4 local_130;
  undefined4 local_12c;
  undefined4 local_128;
  undefined4 local_124;
  undefined4 local_120;
  undefined4 local_11c;
  uint local_118 [7];
  uint local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined4 local_e0;
  undefined4 local_dc;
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
  
                    /* Unresolved local var: u128 bRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 aRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u128 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u128 roundGuardSticky@[???] */
  uVar5 = (uint)*(undefined8 *)in_r1;
  uVar8 = (uint)((ulonglong)*(undefined8 *)in_r1 >> 0x20);
  uVar2 = *(ulonglong *)(in_r1 + 2);
  uVar10 = (uint)uVar2;
  uVar14 = (uint)(uVar2 >> 0x20);
  local_d8[8] = *in_r2;
  local_d8[9] = in_r2[1];
  local_d8[10] = in_r2[2];
  uVar6 = in_r2[3];
  uVar12 = uVar14 & 0x7fffffff;
  uVar4 = uVar6 & 0x7fffffff;
  if ((uVar12 + 0x80010000 < 0x80010001 &&
       (uVar10 != 0 || uVar10 < (uVar8 != 0 || uVar8 < (uVar5 != 0))) <= uVar12) ||
     (uVar4 + 0x80010000 < 0x80010001 &&
      (local_d8[10] != 0 || local_d8[10] < (local_d8[9] != 0 || local_d8[9] < (local_d8[8] != 0)))
      <= uVar4)) {
    if (0x7ffeffff < uVar12 &&
        (uint)(-uVar10 < (uint)(-uVar8 < (uint)(uVar5 == 0))) <= 0x7fff0000 - uVar12) {
      local_d8[0x14] = *in_r1 | (uint)DAT_0004fc40;
      local_d8[0x15] = in_r1[1] | DAT_0004fc40._4_4_;
      local_d8[0x16] = in_r1[2] | (uint)DAT_0004fc48;
      uStack_7c = uVar14 | DAT_0004fc48._4_4_;
      in_r2 = local_148 + 0x30;
      goto LAB_0004ff64;
    }
    if (0x7ffeffff < uVar4 &&
        (uint)(-local_d8[10] < (uint)(-local_d8[9] < (uint)(local_d8[8] == 0))) <=
        0x7fff0000 - uVar4) {
      local_78 = local_d8[8] | (uint)DAT_0004fc40;
      uStack_74 = local_d8[9] | DAT_0004fc40._4_4_;
      uStack_70 = local_d8[10] | (uint)DAT_0004fc48;
      uStack_6c = uVar6 | DAT_0004fc48._4_4_;
      in_r2 = &local_78;
      goto LAB_0004ff64;
    }
    if ((uVar5 == 0 && uVar10 == 0) && (uVar8 == 0 && uVar12 == 0x7fff0000)) {
      if ((local_d8[8] == uVar5 && local_d8[10] == uVar10) &&
          (local_d8[9] == uVar8 && (uVar6 ^ uVar14) == 0x80000000)) {
        in_r1 = (uint *)(DAT_0004fff0 + 0x4fdd8);
      }
      in_r2 = in_r1;
      goto LAB_0004ff64;
    }
    if ((local_d8[8] == 0 && local_d8[10] == 0) && (local_d8[9] == 0 && uVar4 == 0x7fff0000))
    goto LAB_0004ff64;
    if ((uVar5 == 0 && uVar10 == 0) && (uVar8 == 0 && (uVar2 & 0x7fffffff00000000) == 0)) {
      if ((local_d8[8] == 0 && local_d8[10] == 0) && (local_d8[9] == 0 && uVar4 == 0)) {
        local_68[2] = local_d8[10] & uVar10;
        local_68[1] = 0;
        local_68[0] = 0;
        local_5c = uVar6 & uVar14;
        in_r2 = local_68;
      }
      goto LAB_0004ff64;
    }
    in_r2 = in_r1;
    if ((local_d8[8] == 0 && local_d8[10] == 0) && (local_d8[9] == 0 && uVar4 == 0))
    goto LAB_0004ff64;
  }
  bVar15 = uVar12 <= uVar4;
  bVar1 = (uint)(local_d8[10] < uVar10 ||
                uVar10 - local_d8[10] <
                (uint)(local_d8[9] < uVar8 || uVar8 - local_d8[9] < (uint)(local_d8[8] <= uVar5)))
          <= uVar12 - uVar4;
  local_d8[0x12] = uVar10;
  uVar4 = uVar6;
  if (bVar15 && bVar1) {
    local_d8[0x12] = local_d8[10];
    local_d8[10] = uVar10;
    uVar4 = uVar14;
  }
  local_d8[0xb] = uVar4 & 0xffff;
  uVar12 = (uVar4 & 0x7fffffff) >> 0x10;
  uVar4 = uVar14;
  if (bVar15 && bVar1) {
    uVar4 = uVar6;
  }
  local_160 = uVar4 & 0xffff;
  local_158 = (uVar4 & 0x7fffffff) >> 0x10;
  local_d8[0x10] = uVar5;
  local_d8[0x11] = uVar8;
  if (bVar15 && bVar1) {
    local_d8[0x10] = local_d8[8];
    local_d8[0x11] = local_d8[9];
    local_d8[8] = uVar5;
    local_d8[9] = uVar8;
  }
  if (local_158 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    local_d8[0xf] = 0;
    local_d8[0xe] = 0;
    local_d8[0xd] = 0;
    local_d8[0xc] = 0;
    iVar7 = LZCOUNT(local_d8[0x12]) + 0x20;
    if (local_160 != 0) {
      iVar7 = LZCOUNT(local_160);
    }
    local_d8[0x13] = local_160;
    iVar9 = LZCOUNT(local_d8[0x10]) + 0x20;
    if (local_d8[0x11] != 0) {
      iVar9 = LZCOUNT(local_d8[0x11]);
    }
    if (local_d8[0x12] == 0 && local_160 == 0) {
      iVar7 = iVar9 + 0x40;
    }
    uVar5 = iVar7 - 0xf;
    iVar7 = -(uVar5 >> 3 & 0xc);
    local_d8[0x10] = *(uint *)((int)local_148 + iVar7 + 0xb0);
    uVar11 = *(uint *)((int)local_148 + iVar7 + 0xb4);
    uVar8 = *(uint *)((int)local_148 + iVar7 + 0xb8);
    uVar10 = uVar5 & 0x1f;
    uVar13 = uVar10 ^ 0x1f;
    local_d8[0x11] = uVar11 << uVar10 | (local_d8[0x10] >> 1) >> uVar13;
    local_160 = *(int *)((int)local_148 + iVar7 + 0xbc) << uVar10 | (uVar8 >> 1) >> uVar13;
    local_d8[0x10] = local_d8[0x10] << uVar10;
    local_d8[0x12] = uVar8 << uVar10 | (uVar11 >> 1) >> uVar13;
    local_158 = 1 - (uVar5 & 0xff);
    if (uVar12 == 0) goto LAB_0004fa48;
  }
  else if (uVar12 == 0) {
LAB_0004fa48:
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    local_d8[7] = 0;
    local_d8[6] = 0;
    local_d8[5] = 0;
    iVar9 = LZCOUNT(local_d8[8]) + 0x20;
    local_d8[4] = 0;
    iVar7 = LZCOUNT(local_d8[10]) + 0x20;
    if (local_d8[0xb] != 0) {
      iVar7 = LZCOUNT(local_d8[0xb]);
    }
    if (local_d8[9] != 0) {
      iVar9 = LZCOUNT(local_d8[9]);
    }
    if (local_d8[10] == 0 && local_d8[0xb] == 0) {
      iVar7 = iVar9 + 0x40;
    }
    uVar12 = iVar7 - 0xf;
    uVar8 = uVar12 & 0x1f;
    iVar7 = -(uVar12 >> 3 & 0xc);
    local_d8[8] = *(uint *)((int)local_148 + iVar7 + 0x90);
    uVar5 = uVar8 ^ 0x1f;
    uVar11 = *(uint *)((int)local_148 + iVar7 + 0x94);
    uVar10 = *(uint *)((int)local_148 + iVar7 + 0x98);
    local_d8[9] = uVar11 << uVar8 | (local_d8[8] >> 1) >> uVar5;
    local_d8[0xb] = *(int *)((int)local_148 + iVar7 + 0x9c) << uVar8 | (uVar10 >> 1) >> uVar5;
    local_d8[10] = uVar10 << uVar8 | (uVar11 >> 1) >> uVar5;
    local_d8[8] = local_d8[8] << uVar8;
    uVar12 = 1 - (uVar12 & 0xff);
  }
  local_d8[1] = local_d8[9] << 3 | local_d8[8] >> 0x1d;
  local_d8[2] = local_d8[10] << 3 | local_d8[9] >> 0x1d;
  local_d8[3] = local_d8[0xb] << 3 | local_d8[10] >> 0x1d | 0x80000;
  local_d8[0] = local_d8[8] << 3;
  if (local_158 != uVar12) {
    uVar12 = local_158 - uVar12;
    if (uVar12 < 0x80) {
                    /* Unresolved local var: u128 sticky@[???] */
      local_dc = 0;
      local_e0 = 0;
      local_e4 = 0;
      local_e8 = 0;
      iVar7 = -(-uVar12 >> 3 & 0xc);
      local_ec = 0;
      local_f0 = 0;
      local_f4 = 0;
      local_f8 = 0;
      local_118[4] = local_d8[0];
      uVar10 = *(uint *)((int)local_148 + iVar7 + 0x74);
      uVar5 = *(uint *)((int)local_148 + iVar7 + 0x78) | *(uint *)((int)local_148 + iVar7 + 0x70);
      local_118[5] = local_d8[1];
      local_118[6] = local_d8[2];
      local_fc = local_d8[3];
      uVar11 = (uVar12 & 0x7f) >> 5;
      uVar8 = uVar12 & 0x1f;
      uVar13 = uVar8 ^ 0x1f;
      local_d8[0] = local_148[uVar11 + 0x10] >> uVar8 | (local_148[uVar11 + 0x11] << 1) << uVar13 |
                    (uint)((uVar5 | uVar10 | *(uint *)((int)local_148 + iVar7 + 0x7c)) <<
                           (-uVar12 & 0x1f) != 0 ||
                          ((uVar10 | uVar5) >> 1) >> (-uVar12 & 0x1f ^ 0x1f) != 0);
      local_d8[2] = local_148[uVar11 + 0x12] >> uVar8 | (local_148[uVar11 + 0x13] << 1) << uVar13;
      local_d8[1] = local_148[uVar11 + 0x11] >> uVar8 | (local_148[uVar11 + 0x12] << 1) << uVar13;
      local_d8[3] = local_148[uVar11 + 0x13] >> uVar8;
    }
    else {
      local_d8[1] = 0;
      local_d8[0] = 1;
      local_d8[2] = 0;
      local_d8[3] = 0;
    }
  }
  uVar5 = local_d8[0x12] << 3 | local_d8[0x11] >> 0x1d;
  uVar8 = local_160 << 3 | local_d8[0x12] >> 0x1d | 0x80000;
  uVar12 = local_d8[0x10] * 8;
  uVar10 = local_d8[0x11] << 3 | local_d8[0x10] >> 0x1d;
  uVar4 = uVar4 & 0x80000000;
  if ((int)(uVar6 ^ uVar14) < 0) {
    local_118[0] = uVar12 - local_d8[0];
    bVar15 = uVar10 - local_d8[1] < (uint)(local_d8[0] <= uVar12);
    local_118[1] = uVar10 - (local_d8[1] + (local_d8[0] > uVar12));
    local_118[2] = uVar5 - (local_d8[2] + (local_d8[1] >= uVar10 && !bVar15));
    local_118[3] = uVar8 - (local_d8[3] +
                           (uVar5 <= local_d8[2] &&
                           (uint)(local_d8[1] < uVar10 || bVar15) <= uVar5 - local_d8[2]));
    if ((uVar12 == local_d8[0] && uVar5 == local_d8[2]) &&
        (uVar10 == local_d8[1] && uVar8 == local_d8[3])) {
      in_r2 = (uint *)(DAT_0004fff4 + 0x4fda0);
      goto LAB_0004ff64;
    }
    if (0x7ffff < local_118[3]) goto joined_r0x0004ff40;
                    /* Unresolved local var: i32 shift@[???] */
    local_11c = 0;
    local_120 = 0;
    iVar9 = LZCOUNT(local_118[0]) + 0x20;
    local_124 = 0;
    local_128 = 0;
    iVar7 = LZCOUNT(local_118[2]) + 0x20;
    if (local_118[3] != 0) {
      iVar7 = LZCOUNT(local_118[3]);
    }
    if (local_118[1] != 0) {
      iVar9 = LZCOUNT(local_118[1]);
    }
    if (local_118[2] == 0 && local_118[3] == 0) {
      iVar7 = iVar9 + 0x40;
    }
    uVar6 = iVar7 - 0xc;
    uVar8 = uVar6 & 0x1f;
    iVar7 = -(uVar6 >> 3 & 0xc);
    uVar12 = *(uint *)((int)local_148 + iVar7 + 0x30);
    uVar14 = uVar8 ^ 0x1f;
    uVar5 = *(uint *)((int)local_148 + iVar7 + 0x34);
    uVar10 = *(uint *)((int)local_148 + iVar7 + 0x38);
    local_118[0] = uVar12 << uVar8;
    local_118[1] = uVar5 << uVar8 | (uVar12 >> 1) >> uVar14;
    local_118[3] = *(int *)((int)local_148 + iVar7 + 0x3c) << uVar8 | (uVar10 >> 1) >> uVar14;
    local_118[2] = uVar10 << uVar8 | (uVar5 >> 1) >> uVar14;
    local_158 = local_158 - uVar6;
  }
  else {
    local_118[0] = local_d8[0] + uVar12;
    bVar15 = CARRY4(local_d8[1],uVar10) ||
             CARRY4(local_d8[1] + uVar10,(uint)CARRY4(local_d8[0],uVar12));
    local_118[1] = local_d8[1] + uVar10 + (uint)CARRY4(local_d8[0],uVar12);
    local_118[2] = local_d8[2] + uVar5 + (uint)bVar15;
    local_118[3] = local_d8[3] + uVar8 +
                   (uint)(CARRY4(local_d8[2],uVar5) || CARRY4(local_d8[2] + uVar5,(uint)bVar15));
    if ((local_118[3] & 0x100000) != 0) {
      bVar3 = (byte)local_118[1];
                    /* Unresolved local var: u128 sticky@[???] */
      local_118[1] = local_118[1] >> 1 | local_118[2] * -0x80000000;
      local_118[0] = (uint)(bVar3 & 1) << 0x1f | local_118[0] >> 1 | local_d8[0] & 1;
      local_158 = local_158 + 1;
      bVar3 = (byte)local_118[3];
      local_118[3] = local_118[3] >> 1;
      local_118[2] = (uint)(bVar3 & 1) << 0x1f | local_118[2] >> 1;
    }
joined_r0x0004ff40:
    if (0x7ffe < (int)local_158) {
      local_58[2] = 0;
      local_58[1] = 0;
      local_58[0] = 0;
      local_58[3] = uVar4 | 0x7fff0000;
      in_r2 = local_58;
      goto LAB_0004ff64;
    }
  }
  if ((int)local_158 < 1) {
    local_148[0] = local_118[0];
    local_12c = 0;
    local_130 = 0;
    local_134 = 0;
    local_138 = 0;
    local_148[1] = local_118[1];
    local_148[2] = local_118[2];
    local_148[3] = local_118[3];
    uVar12 = (4 - local_158 & 0x7f) >> 5;
    uVar6 = 4 - local_158 & 0x1f;
    uVar5 = uVar6 ^ 0x1f;
    local_3c = uVar4 | local_148[uVar12 + 3] >> uVar6;
    local_40 = local_148[uVar12 + 2] >> uVar6 | (local_148[uVar12 + 3] << 1) << uVar5;
    local_44 = local_148[uVar12 + 1] >> uVar6 | (local_148[uVar12 + 2] << 1) << uVar5;
    local_48 = local_148[uVar12] >> uVar6 | (local_148[uVar12 + 1] << 1) << uVar5;
    in_r2 = &local_48;
  }
  else {
    uVar4 = local_118[3] >> 3 & 0xffff | local_158 << 0x10 | uVar4;
    uVar6 = local_118[2] >> 3 | local_118[3] << 0x1d;
    uVar12 = local_118[1] >> 3 | local_118[2] << 0x1d;
    uVar5 = local_118[0] >> 3 | local_118[1] << 0x1d;
    bVar15 = CARRY4(uVar12,(uint)(0xfffffffe < uVar5));
    uStack_2c = uVar4 + CARRY4(uVar6,(uint)bVar15);
    uStack_30 = uVar6 + bVar15;
    uStack_34 = uVar12 + (0xfffffffe < uVar5);
    local_38 = uVar5 + 1;
    if ((local_118[0] & 7) < 5) {
      uStack_2c = uVar4;
      uStack_30 = uVar6;
      uStack_34 = uVar12;
      local_38 = uVar5;
    }
    if ((local_118[0] & 7) == 4) {
      uVar8 = local_118[0] >> 3 & 1;
      local_38 = uVar5 + uVar8;
      bVar15 = CARRY4(uVar12,(uint)CARRY4(uVar5,uVar8));
      uStack_34 = uVar12 + CARRY4(uVar5,uVar8);
      uStack_30 = uVar6 + bVar15;
      uStack_2c = uVar4 + CARRY4(uVar6,(uint)bVar15);
    }
    in_r2 = &local_38;
  }
LAB_0004ff64:
  uVar6 = in_r2[1];
  uVar4 = in_r2[2];
  uVar12 = in_r2[3];
  *in_r0 = *in_r2;
  in_r0[1] = uVar6;
  in_r0[2] = uVar4;
  in_r0[3] = uVar12;
  return;
}

