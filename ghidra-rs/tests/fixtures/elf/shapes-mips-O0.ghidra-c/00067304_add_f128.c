
void add_f128(f128 a,f128 b)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint *puVar7;
  uint *puVar8;
  uint uVar9;
  uint *puVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint local_140 [51];
  uint local_74;
  uint local_70;
  uint local_6c;
  uint local_68;
  uint local_64;
  uint local_60 [3];
  uint local_54;
  uint local_50 [4];
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  int local_24;
  
  puVar10 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar8 = SUB164((undefined1  [16])a >> 0x20,0);
  puVar7 = SUB164(a,0);
                    /* Unresolved local var: u128 bRep@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 aRep@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u128 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u128 roundGuardSticky@[???]
                       Unresolved local var: u128 result@[???] */
  uVar11 = puVar8[3];
  local_140[0x30] = *puVar8;
  local_140[0x32] = puVar8[2];
  local_140[0x31] = puVar8[1];
  uVar12 = puVar10[3];
  local_68 = puVar10[2];
  local_6c = puVar10[1];
  local_70 = *puVar10;
  uVar9 = uVar11 & 0x7fffffff;
  bVar2 = local_140[0x31] == 0 && local_140[0x30] == 0;
  bVar1 = uVar9 + 0x80010000 < 0x80010000;
  if (local_140[0x32] == 0 && uVar9 == 0) {
    bVar1 = bVar2;
  }
  uVar6 = uVar12 & 0x7fffffff;
  if (bVar1) {
LAB_000676f0:
    bVar1 = uVar9 >> 0x10 < 0x7fff;
    if (local_140[0x32] == 0 && uVar9 == 0x7fff0000) {
      bVar1 = bVar2;
    }
    if (!bVar1) {
      local_74 = uVar11 | 0x8000;
      puVar10 = local_140 + 0x30;
      goto LAB_00067b1c;
    }
    bVar1 = uVar6 >> 0x10 < 0x7fff;
    if (local_68 == 0 && uVar6 == 0x7fff0000) {
      bVar1 = local_6c == 0 && local_70 == 0;
    }
    if (!bVar1) {
      local_64 = uVar12 | 0x8000;
      puVar10 = &local_70;
      goto LAB_00067b1c;
    }
    if ((local_140[0x30] == 0 && local_140[0x32] == 0) &&
        (local_140[0x31] == 0 && uVar9 == 0x7fff0000)) {
      if ((local_70 == local_140[0x30] && local_68 == local_140[0x32]) &&
          (local_6c == local_140[0x31] && (uVar12 ^ uVar11) == 0x80000000)) {
        puVar8 = &__anon_973085941;
      }
      puVar10 = puVar8;
      goto LAB_00067b1c;
    }
    if ((local_70 == 0 && local_68 == 0) && (local_6c == 0 && uVar6 == 0x7fff0000))
    goto LAB_00067b1c;
    if ((local_140[0x30] == 0 && local_140[0x32] == 0) && (local_140[0x31] == 0 && uVar9 == 0)) {
      if ((local_70 == 0 && local_68 == 0) && (local_6c == 0 && uVar6 == 0)) {
        local_60[2] = local_68 & local_140[0x32];
        local_54 = uVar12 & uVar11;
        local_60[1] = 0;
        local_60[0] = 0;
        puVar10 = local_60;
      }
      goto LAB_00067b1c;
    }
    puVar10 = puVar8;
    if ((local_70 == 0 && local_68 == 0) && (local_6c == 0 && uVar6 == 0)) goto LAB_00067b1c;
  }
  else {
    bVar1 = uVar6 + 0x80010000 < 0x80010000;
    if (local_68 == 0 && uVar6 + 0x80010000 == 0x80010000) {
      bVar1 = local_6c == 0 && local_70 == 0;
    }
    if (bVar1) goto LAB_000676f0;
  }
  bVar1 = local_140[0x31] < local_6c;
  if (local_6c == local_140[0x31]) {
    bVar1 = local_140[0x30] < local_70;
  }
  bVar2 = uVar9 < uVar6;
  if ((uVar6 ^ uVar9) == 0) {
    bVar2 = local_140[0x32] < local_68;
  }
  if (local_68 == local_140[0x32] && (uVar6 ^ uVar9) == 0) {
    bVar2 = bVar1;
  }
  local_140[0x2c] = local_140[0x30];
  local_140[0x2d] = local_140[0x31];
  local_140[0x2e] = local_140[0x32];
  local_140[0x27] = uVar12;
  uVar9 = uVar11;
  if (bVar2) {
    local_140[0x2c] = local_70;
    local_140[0x2d] = local_6c;
    local_140[0x2e] = local_68;
    local_140[0x27] = uVar11;
    uVar9 = uVar12;
  }
  local_140[0x2f] = uVar9 & 0xffff;
  uVar6 = (uVar9 & 0x7fffffff) >> 0x10;
  uVar4 = (local_140[0x27] & 0x7fffffff) >> 0x10;
  if (uVar6 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    local_140[0x2b] = 0;
    local_140[0x2a] = 0;
    local_140[0x29] = 0;
    local_140[0x28] = 0;
    iVar3 = LZCOUNT(local_140[0x2e]) + 0x20;
    if (local_140[0x2f] != 0) {
      iVar3 = LZCOUNT(local_140[0x2f]);
    }
    iVar5 = LZCOUNT(local_140[0x2c]) + 0x20;
    if (local_140[0x2d] != 0) {
      iVar5 = LZCOUNT(local_140[0x2d]);
    }
    iVar5 = iVar5 + 0x40;
    if (local_140[0x2e] != 0 || local_140[0x2f] != 0) {
      iVar5 = iVar3;
    }
    uVar6 = iVar5 - 0xf;
    uVar13 = uVar6 & 0x1f ^ 0x1f;
    iVar3 = -(uVar6 >> 3 & 0xc);
    uVar16 = *(uint *)((int)local_140 + iVar3 + 0xb8);
    uVar14 = *(uint *)((int)local_140 + iVar3 + 0xb4);
    local_140[0x2c] = *(uint *)((int)local_140 + iVar3 + 0xb0);
    local_140[0x2f] =
         *(int *)((int)local_140 + iVar3 + 0xbc) << (uVar6 & 0x1f) | (uVar16 >> 1) >> uVar13;
    local_140[0x2e] = uVar16 << (uVar6 & 0x1f) | (uVar14 >> 1) >> uVar13;
    local_140[0x2d] = uVar14 << (uVar6 & 0x1f) | (local_140[0x2c] >> 1) >> uVar13;
    local_140[0x2c] = local_140[0x2c] << (uVar6 & 0x1f);
    uVar6 = 1 - (uVar6 & 0xff);
  }
  if (bVar2) {
    local_70 = local_140[0x30];
    local_6c = local_140[0x31];
    local_68 = local_140[0x32];
  }
  local_140[0x27] = local_140[0x27] & 0xffff;
  if (uVar4 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    local_140[0x26] = local_68;
    local_140[0x24] = local_70;
    local_140[0x25] = local_6c;
    local_140[0x23] = 0;
    local_140[0x22] = 0;
    local_140[0x21] = 0;
    local_140[0x20] = 0;
    iVar3 = LZCOUNT(local_68) + 0x20;
    if (local_140[0x27] != 0) {
      iVar3 = LZCOUNT(local_140[0x27]);
    }
    iVar5 = LZCOUNT(local_70) + 0x20;
    if (local_6c != 0) {
      iVar5 = LZCOUNT(local_6c);
    }
    iVar5 = iVar5 + 0x40;
    if (local_68 != 0 || local_140[0x27] != 0) {
      iVar5 = iVar3;
    }
    uVar16 = iVar5 - 0xf;
    uVar13 = uVar16 & 0x1f ^ 0x1f;
    iVar3 = -(uVar16 >> 3 & 0xc);
    uVar14 = *(uint *)((int)local_140 + iVar3 + 0x98);
    uVar17 = *(uint *)((int)local_140 + iVar3 + 0x94);
    uVar4 = *(uint *)((int)local_140 + iVar3 + 0x90);
    local_140[0x27] =
         *(int *)((int)local_140 + iVar3 + 0x9c) << (uVar16 & 0x1f) | (uVar14 >> 1) >> uVar13;
    local_70 = uVar4 << (uVar16 & 0x1f);
    local_68 = uVar14 << (uVar16 & 0x1f) | (uVar17 >> 1) >> uVar13;
    local_6c = uVar17 << (uVar16 & 0x1f) | (uVar4 >> 1) >> uVar13;
    uVar4 = 1 - (uVar16 & 0xff);
  }
  local_140[0x1c] = local_70 << 3;
  local_140[0x1d] = local_6c << 3 | local_70 >> 0x1d;
  local_140[0x1e] = local_68 << 3 | local_6c >> 0x1d;
  local_140[0x1f] = local_140[0x27] << 3 | local_68 >> 0x1d | 0x80000;
  if (uVar6 != uVar4) {
    uVar4 = uVar6 - uVar4;
    if (uVar4 < 0x80) {
                    /* Unresolved local var: u128 sticky@[???] */
      uVar13 = -uVar4;
      local_140[0x1b] = 0;
      local_140[0x1a] = 0;
      local_140[0x19] = 0;
      local_140[0x18] = 0;
      uVar17 = uVar4 >> 3 & 0xc;
      iVar3 = -(uVar13 >> 3 & 0xc);
      local_140[0x10] = local_140[0x1c];
      local_140[0x11] = local_140[0x1d];
      local_140[0x13] = local_140[0x1f];
      local_140[0x12] = local_140[0x1e];
      local_140[0x17] = 0;
      local_140[0x16] = 0;
      local_140[0x15] = 0;
      local_140[0x14] = 0;
      uVar15 = *(uint *)((int)local_140 + iVar3 + 0x74) |
               *(uint *)((int)local_140 + iVar3 + 0x78) | *(uint *)((int)local_140 + iVar3 + 0x70);
      local_140[0x1f] = *(uint *)((int)local_140 + uVar17 + 0x4c);
      uVar16 = *(uint *)((int)local_140 + uVar17 + 0x48);
      uVar18 = *(uint *)((int)local_140 + uVar17 + 0x44);
      uVar14 = uVar4 & 0x1f ^ 0x1f;
      local_140[0x1c] =
           *(uint *)((int)local_140 + uVar17 + 0x40) >> (uVar4 & 0x1f) | (uVar18 << 1) << uVar14 |
           (uint)((uVar15 | *(uint *)((int)local_140 + iVar3 + 0x7c)) << (uVar13 & 0x1f) != 0 ||
                 (uVar15 >> 1) >> (uVar13 & 0x1f ^ 0x1f) != 0);
      local_140[0x1e] = uVar16 >> (uVar4 & 0x1f) | (local_140[0x1f] << 1) << uVar14;
      local_140[0x1f] = local_140[0x1f] >> (uVar4 & 0x1f);
      local_140[0x1d] = uVar18 >> (uVar4 & 0x1f) | (uVar16 << 1) << uVar14;
    }
    else {
      local_140[0x1d] = 0;
      local_140[0x1c] = 1;
      local_140[0x1e] = 0;
      local_140[0x1f] = 0;
    }
  }
  uVar14 = local_140[0x2d] << 3 | local_140[0x2c] >> 0x1d;
  uVar4 = local_140[0x2e] << 3 | local_140[0x2d] >> 0x1d;
  local_140[0x2c] = local_140[0x2c] * 8;
  uVar9 = uVar9 & 0x80000000;
  uVar13 = local_140[0x2f] << 3 | local_140[0x2e] >> 0x1d | 0x80000;
  if ((int)(uVar12 ^ uVar11) < 0) {
    if ((local_140[0x2c] == local_140[0x1c] && uVar4 == local_140[0x1e]) &&
        ((uVar14 ^ local_140[0x1d]) == 0 && uVar13 == local_140[0x1f])) {
      puVar10 = &__anon_973085124;
      goto LAB_00067b1c;
    }
    local_140[0xc] = local_140[0x2c] - local_140[0x1c];
    uVar11 = (uint)(uVar14 < local_140[0x1d]);
    if ((uVar14 ^ local_140[0x1d]) == 0) {
      uVar11 = (uint)(local_140[0x2c] < local_140[0x1c]);
    }
    local_140[0xe] = (uVar4 - local_140[0x1e]) - uVar11;
    local_140[0xd] = (uVar14 - local_140[0x1d]) - (uint)(local_140[0x2c] < local_140[0x1c]);
    local_140[0xf] =
         ((uVar13 - local_140[0x1f]) - (uint)(uVar4 < local_140[0x1e])) -
         (uint)(uVar4 - local_140[0x1e] < uVar11);
    if ((local_140[0xe] != 0xffffffff || local_140[0xf] != 0x7ffff) && local_140[0xf] >> 0x13 != 0)
    goto LAB_000679ac;
                    /* Unresolved local var: i32 shift@[???] */
    local_140[0xb] = 0;
    local_140[10] = 0;
    local_140[9] = 0;
    local_140[8] = 0;
    iVar3 = LZCOUNT(local_140[0xe]) + 0x20;
    if (local_140[0xf] != 0) {
      iVar3 = LZCOUNT(local_140[0xf]);
    }
    iVar5 = LZCOUNT(local_140[0xc]) + 0x20;
    if (local_140[0xd] != 0) {
      iVar5 = LZCOUNT(local_140[0xd]);
    }
    iVar5 = iVar5 + 0x40;
    if (local_140[0xe] != 0 || local_140[0xf] != 0) {
      iVar5 = iVar3;
    }
    uVar11 = iVar5 - 0xc;
    uVar6 = uVar6 - uVar11;
    uVar4 = uVar11 & 0x1f ^ 0x1f;
    iVar3 = -(uVar11 >> 3 & 0xc);
    uVar14 = *(uint *)((int)local_140 + iVar3 + 0x34);
    uVar12 = *(uint *)((int)local_140 + iVar3 + 0x38);
    uVar13 = *(uint *)((int)local_140 + iVar3 + 0x30);
    local_140[0xe] = uVar12 << (uVar11 & 0x1f) | (uVar14 >> 1) >> uVar4;
    local_140[0xf] =
         *(int *)((int)local_140 + iVar3 + 0x3c) << (uVar11 & 0x1f) | (uVar12 >> 1) >> uVar4;
    local_140[0xc] = uVar13 << (uVar11 & 0x1f);
    local_140[0xd] = uVar14 << (uVar11 & 0x1f) | (uVar13 >> 1) >> uVar4;
  }
  else {
    local_140[0xc] = local_140[0x1c] + local_140[0x2c];
    local_140[0xd] = local_140[0x1d] + uVar14 + (uint)(local_140[0xc] < local_140[0x1c]);
    local_140[0xe] = (uint)(local_140[0xd] < local_140[0x1d]);
    if (local_140[0xd] == local_140[0x1d]) {
      local_140[0xe] = (uint)(local_140[0xc] < local_140[0x1c]);
    }
    uVar4 = local_140[0x1e] + uVar4;
    local_140[0xe] = uVar4 + local_140[0xe];
    local_140[0xf] =
         local_140[0x1f] + uVar13 + (uint)(uVar4 < local_140[0x1e]) + (uint)(local_140[0xe] < uVar4)
    ;
    if ((local_140[0xf] & 0x100000) != 0) {
                    /* Unresolved local var: u128 sticky@[???] */
      uVar11 = local_140[0xd] * -0x80000000;
      uVar12 = local_140[0xf] * -0x80000000;
      uVar6 = uVar6 + 1;
      local_140[0xf] = local_140[0xf] >> 1;
      local_140[0xd] = local_140[0xd] >> 1 | local_140[0xe] * -0x80000000;
      local_140[0xe] = local_140[0xe] >> 1 | uVar12;
      local_140[0xc] = local_140[0xc] >> 1 | uVar11 | local_140[0x1c] & 1;
    }
LAB_000679ac:
    if (0x7ffe < (int)uVar6) {
      local_50[2] = 0;
      local_50[3] = uVar9 | 0x7fff0000;
      local_50[1] = 0;
      local_50[0] = 0;
      puVar10 = local_50;
      goto LAB_00067b1c;
    }
  }
  if ((int)uVar6 < 1) {
    local_140[1] = local_140[0xd];
    local_140[3] = local_140[0xf];
    local_140[0] = local_140[0xc];
    local_140[2] = local_140[0xe];
    local_140[7] = 0;
    local_140[6] = 0;
    local_140[5] = 0;
    local_140[4] = 0;
    uVar6 = 4 - uVar6;
    uVar11 = uVar6 >> 3 & 0xc;
    uVar12 = uVar6 & 0x1f ^ 0x1f;
    uVar4 = *(uint *)((int)local_140 + uVar11 + 0xc);
    uVar13 = *(uint *)((int)local_140 + uVar11 + 8);
    uVar14 = *(uint *)((int)local_140 + uVar11 + 4);
    local_34 = uVar4 >> (uVar6 & 0x1f) | uVar9;
    local_38 = uVar13 >> (uVar6 & 0x1f) | (uVar4 << 1) << uVar12;
    local_3c = uVar14 >> (uVar6 & 0x1f) | (uVar13 << 1) << uVar12;
    local_40 = *(uint *)((int)local_140 + uVar11) >> (uVar6 & 0x1f) | (uVar14 << 1) << uVar12;
    puVar10 = &local_40;
  }
  else {
    uVar4 = local_140[0xc] >> 3 | local_140[0xd] << 0x1d;
    uVar12 = local_140[0xd] >> 3 | local_140[0xe] << 0x1d;
    uVar11 = local_140[0xe] >> 3 | local_140[0xf] << 0x1d;
    if ((local_140[0xc] & 7) == 4) {
      local_30 = uVar4 + (local_140[0xc] >> 3 & 1);
      local_2c = uVar12 + (local_30 < uVar4);
      local_28 = (uint)(local_2c < uVar12);
      if (local_30 < uVar4 == 0) {
        local_28 = 0;
      }
    }
    else {
      local_30 = uVar4 + (4 < (local_140[0xc] & 7));
      local_2c = uVar12 + (local_30 < uVar4);
      local_28 = (uint)(local_2c < uVar12);
      if (local_30 < uVar4 == 0) {
        local_28 = 0;
      }
    }
    local_28 = uVar11 + local_28;
    local_24 = (local_140[0xf] >> 3 & 0xffff | uVar6 << 0x10 | uVar9) + (uint)(local_28 < uVar11);
    puVar10 = &local_30;
  }
LAB_00067b1c:
  puVar7[3] = puVar10[3];
  puVar7[2] = puVar10[2];
  puVar7[1] = puVar10[1];
  *puVar7 = *puVar10;
  return;
}

