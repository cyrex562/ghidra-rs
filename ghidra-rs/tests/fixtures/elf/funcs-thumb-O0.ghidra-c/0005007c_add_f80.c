
void add_f80(f80 a,f80 b)

{
  byte bVar1;
  undefined8 *in_r0;
  uint uVar2;
  uint uVar3;
  uint *in_r1;
  uint *in_r2;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  ushort uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  undefined8 uVar14;
  uint local_148 [18];
  uint local_100;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined4 local_e0;
  undefined4 local_dc;
  uint local_d8 [22];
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
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u80 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 aRep@[???]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u80 aSignificand@[???]
                       Unresolved local var: u80 bSignificand@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u80 roundGuardSticky@[???] */
  local_70 = (ushort)in_r2[2];
  uVar2 = (uint)local_70;
  local_80 = (ushort)in_r1[2];
  uVar4 = (uint)local_80;
  uVar7 = in_r1[1];
  local_78 = *in_r2;
  local_d8[9] = in_r2[1];
  uVar3 = uVar2 & 0x7fff;
  local_d8[0x14] = *in_r1;
  uVar5 = uVar4 & 0x7fff;
  uVar6 = uVar5 - ((uVar7 < 0x80000000) + 0x7fff) & 0xffff;
  if ((uVar6 < 0x8001 &&
       (uint)(0x80000000 < uVar7 + 0x80000000 || uVar7 < (local_d8[0x14] != 0)) <= uVar6 - 0x8000)
     || (uVar6 = uVar3 - ((local_d8[9] < 0x80000000) + 0x7fff) & 0xffff,
        uVar6 < 0x8001 &&
        (uint)(0x80000000 < local_d8[9] + 0x80000000 || local_d8[9] < (local_78 != 0)) <=
        uVar6 - 0x8000)) {
    if (0x7ffe < uVar5 &&
        (uint)(uVar7 < 0x80000000 || 0x80000000 - uVar7 < (uint)(local_d8[0x14] == 0)) <=
        0x7fff - uVar5) {
      local_d8[0x15] = uVar7 | 0x40000000;
      in_r2 = local_148 + 0x30;
      goto LAB_00050718;
    }
    if (0x7ffe < uVar3 &&
        (uint)(local_d8[9] < 0x80000000 || 0x80000000 - local_d8[9] < (uint)(local_78 == 0)) <=
        0x7fff - uVar3) {
      local_74 = local_d8[9] | 0x40000000;
      in_r2 = &local_78;
      goto LAB_00050718;
    }
    if ((local_d8[0x14] == 0 && uVar5 == 0x7fff) && uVar7 == 0x80000000) {
      if ((local_78 == local_d8[0x14] && (local_70 ^ local_80) == 0x8000) && local_d8[9] == uVar7) {
        in_r1 = (uint *)(DAT_00050790 + 0x504fc);
      }
      in_r2 = in_r1;
      goto LAB_00050718;
    }
    if ((local_78 == 0 && uVar3 == 0x7fff) && local_d8[9] == 0x80000000) goto LAB_00050718;
    if ((local_d8[0x14] == 0 && (local_80 & 0x7fff) == 0) && uVar7 == 0) {
      if ((local_78 == 0 && (local_70 & 0x7fff) == 0) && local_d8[9] == 0) {
        local_68[1] = 0;
        local_68[0] = 0;
        local_60 = local_70 & local_80;
        in_r2 = local_68;
      }
      goto LAB_00050718;
    }
    in_r2 = in_r1;
    if ((local_78 == 0 && (local_70 & 0x7fff) == 0) && local_d8[9] == 0) goto LAB_00050718;
  }
  uVar10 = 0;
  uVar6 = uVar4;
  local_d8[0x11] = uVar7;
  local_d8[0x10] = local_d8[0x14];
  if (uVar5 <= uVar3 &&
      (uint)(local_d8[9] < uVar7 || uVar7 - local_d8[9] < (uint)(local_78 <= local_d8[0x14])) <=
      uVar5 - uVar3) {
    uVar6 = uVar2;
    uVar2 = uVar4;
    local_d8[0x11] = local_d8[9];
    local_d8[9] = uVar7;
    local_d8[0x10] = local_78;
    local_78 = local_d8[0x14];
  }
  uVar2 = uVar2 & 0x7fff;
  uVar3 = uVar6 & 0x7fff;
  if (uVar3 == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    local_d8[0x12] = 0;
    uVar3 = LZCOUNT(local_d8[0x10]) + 0x20;
    if (local_d8[0x11] != 0) {
      uVar3 = LZCOUNT(local_d8[0x11]);
    }
    local_d8[0x13] = 0;
    local_d8[0xf] = 0;
    local_d8[0xe] = 0;
    uVar5 = uVar3 & 0x1f;
    local_d8[0xd] = 0;
    local_d8[0xc] = 0;
    iVar12 = -(uVar3 >> 3 & 0xc);
    local_d8[0x10] = *(uint *)((int)local_148 + iVar12 + 0xb0);
    uVar4 = *(uint *)((int)local_148 + iVar12 + 0xb4);
    local_d8[0x11] = uVar4 << uVar5 | (local_d8[0x10] >> 1) >> (uVar5 ^ 0x1f);
    local_d8[0x10] = local_d8[0x10] << uVar5;
    uVar4 = (*(int *)((int)local_148 + iVar12 + 0xb8) << uVar5 | (uVar4 >> 1) >> (uVar5 ^ 0x1f)) &
            0xffff;
    uVar3 = 1 - uVar3;
  }
  else {
    uVar4 = 0;
  }
  if (uVar2 == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    local_d8[0xb] = 0;
    local_d8[10] = 0;
    local_d8[7] = 0;
    local_d8[6] = 0;
    local_d8[5] = 0;
    local_d8[4] = 0;
    uVar2 = LZCOUNT(local_78) + 0x20;
    if (local_d8[9] != 0) {
      uVar2 = LZCOUNT(local_d8[9]);
    }
    local_d8[8] = local_78;
    uVar7 = uVar2 & 0x1f;
    iVar12 = -(uVar2 >> 3 & 0xc);
    local_78 = *(uint *)((int)local_148 + iVar12 + 0x90);
    uVar5 = *(uint *)((int)local_148 + iVar12 + 0x94);
    local_d8[9] = uVar5 << uVar7 | (local_78 >> 1) >> (uVar7 ^ 0x1f);
    local_78 = local_78 << uVar7;
    uVar10 = (*(int *)((int)local_148 + iVar12 + 0x98) << uVar7 | (uVar5 >> 1) >> (uVar7 ^ 0x1f)) &
             0xffff;
    uVar2 = 1 - uVar2;
  }
  local_d8[1] = local_d8[9] << 3 | local_78 >> 0x1d;
  local_d8[0] = local_78 << 3;
  local_d8[2] = (uVar10 & 0x1fff) << 3 | local_d8[9] >> 0x1d | 4;
  if (uVar3 != uVar2) {
    uVar2 = uVar3 - uVar2;
    if (uVar2 < 0x50) {
                    /* Unresolved local var: u80 sticky@[???] */
      local_dc = 0;
      local_e0 = 0;
      local_e4 = 0;
      local_e8 = 0;
      iVar12 = -(0x50 - uVar2 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_148 + iVar12 + 0x70);
      local_ec = 0;
      local_f0 = 0;
      local_f4 = 0;
      local_f8 = 0;
      local_fc = 0;
      uVar7 = *(uint *)((int)local_148 + iVar12 + 0x74);
      local_148[0x10] = local_d8[0];
      uVar11 = 0x50 - uVar2 & 0x1f;
      local_100 = local_d8[2];
      local_148[0x11] = local_d8[1];
      uVar5 = (uVar2 & 0x7f) >> 5;
      uVar2 = uVar2 & 0x1f;
      uVar13 = uVar2 ^ 0x1f;
      local_d8[0] = local_148[uVar5 + 0x10] >> uVar2 | (local_148[uVar5 + 0x11] << 1) << uVar13 |
                    (uint)((((*(int *)((int)local_148 + iVar12 + 0x78) << uVar11 |
                             (uVar7 >> 1) >> (uVar11 ^ 0x1f)) & 0xffff) != 0 ||
                           (uVar10 | uVar7) << uVar11 != 0) || (uVar10 >> 1) >> (uVar11 ^ 0x1f) != 0
                          );
      local_d8[1] = local_148[uVar5 + 0x11] >> uVar2 | (local_148[uVar5 + 0x12] << 1) << uVar13;
      local_d8[2] = (local_148[uVar5 + 0x12] >> uVar2 | (local_148[uVar5 + 0x13] << 1) << uVar13) &
                    0xffff;
    }
    else {
      local_d8[1] = 0;
      local_d8[0] = 1;
      local_d8[2] = 0;
    }
  }
  uVar5 = local_d8[0x11] << 3 | local_d8[0x10] >> 0x1d;
  uVar2 = (uVar4 & 0x1fff) << 3 | local_d8[0x11] >> 0x1d | 4;
  local_d8[0x10] = local_d8[0x10] * 8;
  if ((short)(local_70 ^ local_80) < 0 || (short)(local_70 ^ local_80) >> 0x1f < -1) {
    local_148[0xc] = local_d8[0x10] - local_d8[0];
    local_148[0xd] = uVar5 - (local_d8[1] + (local_d8[0] > local_d8[0x10]));
    uVar4 = uVar2 - (local_d8[2] +
                    (uVar5 <= local_d8[1] &&
                    (uint)(local_d8[0] <= local_d8[0x10]) <= uVar5 - local_d8[1]));
    if ((local_d8[0x10] == local_d8[0] && uVar2 == local_d8[2]) && uVar5 == local_d8[1]) {
      in_r2 = (uint *)(DAT_00050794 + 0x504a8);
      goto LAB_00050718;
    }
    local_148[0xe] = uVar4 & 0xffff;
    if (3 < local_148[0xe]) goto LAB_000505d8;
                    /* Unresolved local var: i32 shift@[???] */
    local_148[0xb] = 0;
    local_148[10] = 0;
    uVar2 = uVar4 * 0x10000 | local_148[0xd] >> 0x10;
    local_148[9] = 0;
    local_148[8] = 0;
    iVar12 = LZCOUNT(local_148[0xc] >> 0x10 | local_148[0xd] * 0x10000) + 0x20;
    if (uVar2 != 0) {
      iVar12 = LZCOUNT(uVar2);
    }
    iVar8 = 0x40;
    if (local_148[0xc] * 0x10000 != 0) {
      iVar8 = LZCOUNT(local_148[0xc] * 0x10000);
    }
    if ((local_148[0xc] | local_148[0xd]) >> 0x10 == 0 &&
        ((local_148[0xd] & 0xffff) == 0 && local_148[0xe] == 0)) {
      iVar12 = iVar8 + 0x40;
    }
    uVar2 = iVar12 - 0xd;
    uVar5 = uVar2 & 0x1f;
    uVar3 = uVar3 - uVar2;
    iVar12 = -(uVar2 >> 3 & 0xc);
    uVar4 = *(uint *)((int)local_148 + iVar12 + 0x30);
    uVar2 = *(uint *)((int)local_148 + iVar12 + 0x34);
    local_148[0xc] = uVar4 << uVar5;
    local_148[0xd] = uVar2 << uVar5 | (uVar4 >> 1) >> (uVar5 ^ 0x1f);
    local_148[0xe] =
         (*(int *)((int)local_148 + iVar12 + 0x38) << uVar5 | (uVar2 >> 1) >> (uVar5 ^ 0x1f)) &
         0xffff;
  }
  else {
    local_148[0xc] = local_d8[0] + local_d8[0x10];
    local_148[0xd] = local_d8[1] + uVar5 + (uint)CARRY4(local_d8[0],local_d8[0x10]);
    uVar2 = local_d8[2] + uVar2 +
            (uint)(CARRY4(local_d8[1],uVar5) ||
                  CARRY4(local_d8[1] + uVar5,(uint)CARRY4(local_d8[0],local_d8[0x10])));
    local_148[0xe] = uVar2 & 0xffff;
    if ((uVar2 & 8) != 0) {
                    /* Unresolved local var: u80 sticky@[???] */
      uVar3 = uVar3 + 1;
      local_148[0xe] = local_148[0xe] >> 1;
      bVar1 = (byte)local_148[0xd];
      local_148[0xd] = local_148[0xd] >> 1 | uVar2 * -0x80000000;
      local_148[0xc] = (uint)(bVar1 & 1) << 0x1f | local_148[0xc] >> 1 | local_d8[0] & 1;
    }
LAB_000505d8:
    if (0x7ffe < (int)uVar3) {
      local_58[1] = 0x80000000;
      local_58[0] = 0;
      local_50 = (ushort)uVar6 | 0x7fff;
      in_r2 = local_58;
      goto LAB_00050718;
    }
  }
  uVar9 = (ushort)uVar6 & 0x8000;
  if ((int)uVar3 < 1) {
    local_148[0] = local_148[0xc];
    local_148[7] = 0;
    local_148[6] = 0;
    local_148[5] = 0;
    local_148[4] = 0;
    local_148[3] = 0;
    local_148[2] = local_148[0xe];
    local_148[1] = local_148[0xd];
    uVar4 = (4 - uVar3 & 0x7f) >> 5;
    uVar2 = 4 - uVar3 & 0x1f;
    uVar3 = uVar2 ^ 0x1f;
    local_44 = local_148[uVar4 + 1] >> uVar2 | (local_148[uVar4 + 2] << 1) << uVar3;
    local_48 = local_148[uVar4] >> uVar2 | (local_148[uVar4 + 1] << 1) << uVar3;
    local_40 = (ushort)(local_148[uVar4 + 2] >> uVar2) |
               (ushort)((local_148[uVar4 + 3] << 1) << uVar3) | uVar9;
    in_r2 = &local_48;
  }
  else {
    uVar4 = local_148[0xd] >> 3 | local_148[0xe] << 0x1d;
    uVar5 = local_148[0xc] >> 3 | local_148[0xd] << 0x1d;
    uVar9 = (ushort)uVar3 | uVar9;
    local_30 = uVar9 + CARRY4(uVar4,(uint)(0xfffffffe < uVar5));
    uVar2 = uVar4 + (0xfffffffe < uVar5);
    local_38 = uVar5 + 1;
    if ((local_148[0xc] & 7) < 5) {
      local_30 = uVar9;
      uVar2 = uVar4;
      local_38 = uVar5;
    }
    if ((local_148[0xc] & 7) == 4) {
      uVar3 = local_148[0xc] >> 3 & 1;
      local_38 = uVar5 + uVar3;
      uVar2 = uVar4 + CARRY4(uVar5,uVar3);
      local_30 = uVar9 + CARRY4(uVar4,(uint)CARRY4(uVar5,uVar3));
    }
    local_34 = uVar2 | 0x80000000;
    in_r2 = &local_38;
  }
LAB_00050718:
  uVar14 = *(undefined8 *)(in_r2 + 2);
  *in_r0 = *(undefined8 *)in_r2;
  in_r0[1] = uVar14;
  return;
}

