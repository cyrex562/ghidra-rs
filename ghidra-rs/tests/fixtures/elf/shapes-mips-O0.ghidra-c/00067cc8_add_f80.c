
void add_f80(f80 a,f80 b)

{
  bool bVar1;
  bool bVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint *puVar7;
  ushort uVar8;
  uint *puVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint local_130 [50];
  ushort local_68;
  uint local_60;
  uint local_5c;
  ushort local_58;
  uint local_50 [2];
  ushort local_48;
  uint local_40 [2];
  ushort local_38;
  uint local_30;
  uint local_2c;
  ushort local_28;
  uint local_20;
  uint local_1c;
  short local_18;
  
  puVar9 = (uint *)CONCAT22((short)((uint)register0x00000018 >> 0x10),(short)((unkuint10)a >> 0x40))
  ;
  puVar7 = (uint *)((unkuint10)a >> 0x20);
  puVar6 = SUB104(a,0);
                    /* Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u80 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 aRep@[???]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u80 aSignificand@[???]
                       Unresolved local var: u80 bSignificand@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u80 roundGuardSticky@[???]
                       Unresolved local var: u80 result@[???] */
  uVar14 = puVar7[1];
  local_68 = (ushort)puVar7[2];
  uVar10 = (uint)local_68;
  local_130[0x30] = *puVar7;
  local_130[0x25] = puVar9[1];
  local_60 = *puVar9;
  uVar5 = uVar10 & 0x7fff;
  bVar2 = -1 < (int)(uVar14 + 0x80000000);
  if (uVar14 == 0) {
    bVar2 = local_130[0x30] == 0;
  }
  uVar18 = (uVar5 + (uVar14 + 0x80000000 < uVar14)) - 0x8000 & 0xffff;
  local_58 = (ushort)puVar9[2];
  uVar12 = (uint)local_58;
  bVar1 = uVar18 >> 0xf == 0;
  if (uVar18 == 0x8000) {
    bVar1 = bVar2;
  }
  uVar18 = uVar12 & 0x7fff;
  if (bVar1) {
LAB_00067fc0:
    bVar2 = -1 < (int)uVar14;
    if (uVar14 == 0x80000000) {
      bVar2 = local_130[0x30] == 0;
    }
    bVar1 = uVar5 < 0x7fff;
    if ((uVar5 ^ 0x7fff) == 0) {
      bVar1 = bVar2;
    }
    if (!bVar1) {
      local_130[0x31] = uVar14 | 0x40000000;
      puVar9 = local_130 + 0x30;
      goto LAB_0006841c;
    }
    bVar2 = -1 < (int)local_130[0x25];
    if (local_130[0x25] == 0x80000000) {
      bVar2 = local_60 == 0;
    }
    bVar1 = uVar18 < 0x7fff;
    if ((uVar18 ^ 0x7fff) == 0) {
      bVar1 = bVar2;
    }
    if (!bVar1) {
      local_5c = local_130[0x25] | 0x40000000;
      puVar9 = &local_60;
      goto LAB_0006841c;
    }
    if ((local_130[0x30] == 0 && (uVar5 ^ 0x7fff) == 0) && uVar14 == 0x80000000) {
      if ((local_60 == local_130[0x30] && (local_58 ^ local_68) == 0x8000) &&
          local_130[0x25] == uVar14) {
        puVar7 = &__anon_973093461;
      }
      puVar9 = puVar7;
      goto LAB_0006841c;
    }
    if ((local_60 == 0 && (uVar18 ^ 0x7fff) == 0) && local_130[0x25] == 0x80000000)
    goto LAB_0006841c;
    if ((local_130[0x30] == 0 && (local_68 & 0x7fff) == 0) && uVar14 == 0) {
      if ((local_60 == 0 && (local_58 & 0x7fff) == 0) && local_130[0x25] == 0) {
        local_48 = local_58 & local_68;
        local_50[1] = 0;
        local_50[0] = 0;
        puVar9 = local_50;
      }
      goto LAB_0006841c;
    }
    puVar9 = puVar7;
    if ((local_60 == 0 && (local_58 & 0x7fff) == 0) && local_130[0x25] == 0) goto LAB_0006841c;
  }
  else {
    uVar4 = local_130[0x25] + 0x80000000;
    bVar2 = -1 < (int)uVar4;
    if (uVar4 == 0x80000000) {
      bVar2 = local_60 == 0;
    }
    uVar4 = (uVar18 + (uVar4 < local_130[0x25])) - 0x8000 & 0xffff;
    bVar1 = uVar4 >> 0xf == 0;
    if (uVar4 == 0x8000) {
      bVar1 = bVar2;
    }
    if (bVar1) goto LAB_00067fc0;
  }
  uVar4 = 0;
  bVar2 = uVar14 < local_130[0x25];
  if (local_130[0x25] == uVar14) {
    bVar2 = local_130[0x30] < local_60;
  }
  bVar1 = uVar5 < uVar18;
  if (uVar18 == uVar5) {
    bVar1 = bVar2;
  }
  local_130[0x2c] = local_130[0x30];
  local_130[0x2d] = uVar14;
  uVar5 = uVar12;
  if (bVar1) {
    local_130[0x2c] = local_60;
    local_130[0x2d] = local_130[0x25];
    uVar5 = uVar10;
    uVar10 = uVar12;
  }
  uVar12 = uVar10 & 0x7fff;
  uVar5 = uVar5 & 0x7fff;
  if (uVar12 == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    local_130[0x2f] = 0;
    local_130[0x2e] = 0;
    local_130[0x2b] = 0;
    local_130[0x2a] = 0;
    local_130[0x29] = 0;
    local_130[0x28] = 0;
    uVar12 = LZCOUNT(local_130[0x2c]) + 0x20;
    if (local_130[0x2d] != 0) {
      uVar12 = LZCOUNT(local_130[0x2d]);
    }
    iVar11 = -(uVar12 >> 3 & 0xc);
    uVar18 = *(uint *)((int)local_130 + iVar11 + 0xb4);
    local_130[0x2c] = *(uint *)((int)local_130 + iVar11 + 0xb0);
    uVar15 = uVar12 & 0x1f ^ 0x1f;
    local_130[0x2d] = uVar18 << (uVar12 & 0x1f) | (local_130[0x2c] >> 1) >> uVar15;
    local_130[0x2c] = local_130[0x2c] << (uVar12 & 0x1f);
    uVar18 = (*(int *)((int)local_130 + iVar11 + 0xb8) << (uVar12 & 0x1f) | (uVar18 >> 1) >> uVar15)
             & 0xffff;
    uVar12 = 1 - uVar12;
    if (bVar1) {
      local_130[0x25] = uVar14;
      local_60 = local_130[0x30];
    }
  }
  else {
    uVar18 = 0;
    if (bVar1) {
      local_130[0x25] = uVar14;
      local_60 = local_130[0x30];
    }
  }
  if (uVar5 == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    local_130[0x24] = local_60;
    local_130[0x27] = 0;
    local_130[0x26] = 0;
    local_130[0x23] = 0;
    local_130[0x22] = 0;
    local_130[0x21] = 0;
    local_130[0x20] = 0;
    uVar14 = LZCOUNT(local_60) + 0x20;
    if (local_130[0x25] != 0) {
      uVar14 = LZCOUNT(local_130[0x25]);
    }
    uVar15 = uVar14 & 0x1f ^ 0x1f;
    iVar11 = -(uVar14 >> 3 & 0xc);
    local_60 = *(uint *)((int)local_130 + iVar11 + 0x90);
    uVar4 = *(uint *)((int)local_130 + iVar11 + 0x94);
    uVar5 = 1 - uVar14;
    local_130[0x25] = uVar4 << (uVar14 & 0x1f) | (local_60 >> 1) >> uVar15;
    uVar4 = (*(int *)((int)local_130 + iVar11 + 0x98) << (uVar14 & 0x1f) | (uVar4 >> 1) >> uVar15) &
            0xffff;
    local_60 = local_60 << (uVar14 & 0x1f);
  }
  local_130[0x1d] = local_130[0x25] << 3 | local_60 >> 0x1d;
  local_130[0x1c] = local_60 << 3;
  local_130[0x1e] = (uVar4 & 0x1fff) << 3 | local_130[0x25] >> 0x1d | 4;
  if (uVar12 != uVar5) {
    uVar5 = uVar12 - uVar5;
    if (uVar5 < 0x50) {
                    /* Unresolved local var: u80 sticky@[???] */
      local_130[0x1b] = 0;
      local_130[0x1a] = 0;
      local_130[0x19] = 0;
      local_130[0x18] = 0;
      uVar14 = 0x50 - uVar5;
      uVar20 = uVar5 >> 3 & 0xc;
      iVar11 = -(uVar14 >> 3 & 0xc);
      uVar16 = *(uint *)((int)local_130 + iVar11 + 0x74);
      uVar19 = *(uint *)((int)local_130 + iVar11 + 0x70);
      local_130[0x17] = 0;
      local_130[0x11] = local_130[0x1d];
      local_130[0x10] = local_130[0x1c];
      local_130[0x12] = local_130[0x1e];
      local_130[0x16] = 0;
      local_130[0x15] = 0;
      local_130[0x14] = 0;
      local_130[0x13] = 0;
      uVar4 = uVar14 & 0x1f ^ 0x1f;
      uVar21 = uVar5 & 0x1f ^ 0x1f;
      uVar17 = *(uint *)((int)local_130 + uVar20 + 0x44);
      uVar15 = *(uint *)((int)local_130 + uVar20 + 0x48);
      local_130[0x1c] =
           *(uint *)((int)local_130 + uVar20 + 0x40) >> (uVar5 & 0x1f) | (uVar17 << 1) << uVar21 |
           (uint)(((uVar19 | uVar16) << (uVar14 & 0x1f) != 0 ||
                  ((*(int *)((int)local_130 + iVar11 + 0x78) << (uVar14 & 0x1f) |
                   (uVar16 >> 1) >> uVar4) & 0xffff) != 0) || (uVar19 >> 1) >> uVar4 != 0);
      local_130[0x1d] = uVar17 >> (uVar5 & 0x1f) | (uVar15 << 1) << uVar21;
      local_130[0x1e] =
           (uVar15 >> (uVar5 & 0x1f) | (*(int *)((int)local_130 + uVar20 + 0x4c) << 1) << uVar21) &
           0xffff;
    }
    else {
      local_130[0x1d] = 0;
      local_130[0x1c] = 1;
      local_130[0x1e] = 0;
    }
  }
  uVar14 = local_130[0x2d] << 3 | local_130[0x2c] >> 0x1d;
  local_130[0x2c] = local_130[0x2c] * 8;
  uVar5 = (uVar18 & 0x1fff) << 3 | local_130[0x2d] >> 0x1d | 4;
  if ((short)(local_58 ^ local_68) >> 0x1f < 0) {
    if ((local_130[0x2c] == local_130[0x1c] && uVar5 == local_130[0x1e]) &&
        (uVar14 ^ local_130[0x1d]) == 0) {
      puVar9 = &__anon_973085124;
      goto LAB_0006841c;
    }
    local_130[0xc] = local_130[0x2c] - local_130[0x1c];
    uVar18 = (uint)(uVar14 < local_130[0x1d]);
    if ((uVar14 ^ local_130[0x1d]) == 0) {
      uVar18 = (uint)(local_130[0x2c] < local_130[0x1c]);
    }
    uVar18 = (uVar5 - local_130[0x1e]) - uVar18;
    local_130[0xe] = uVar18 & 0xffff;
    local_130[0xd] = (uVar14 - local_130[0x1d]) - (uint)(local_130[0x2c] < local_130[0x1c]);
    if (3 < local_130[0xe]) goto LAB_000682cc;
                    /* Unresolved local var: i32 shift@[???] */
    local_130[0xb] = 0;
    local_130[10] = 0;
    local_130[9] = 0;
    local_130[8] = 0;
    iVar11 = 0x40;
    if (local_130[0xc] * 0x10000 != 0) {
      iVar11 = LZCOUNT(local_130[0xc] * 0x10000);
    }
    uVar5 = uVar18 * 0x10000 | local_130[0xd] >> 0x10;
    iVar13 = LZCOUNT(local_130[0xc] >> 0x10 | local_130[0xd] * 0x10000) + 0x20;
    if (uVar5 != 0) {
      iVar13 = LZCOUNT(uVar5);
    }
    iVar11 = iVar11 + 0x40;
    if ((local_130[0xc] | local_130[0xd]) >> 0x10 != 0 ||
        ((local_130[0xd] & 0xffff) != 0 || local_130[0xe] != 0)) {
      iVar11 = iVar13;
    }
    uVar5 = iVar11 - 0xd;
    uVar12 = uVar12 - uVar5;
    uVar18 = uVar5 & 0x1f ^ 0x1f;
    iVar11 = -(uVar5 >> 3 & 0xc);
    local_130[0xc] = *(uint *)((int)local_130 + iVar11 + 0x30);
    uVar14 = *(uint *)((int)local_130 + iVar11 + 0x34);
    local_130[0xd] = uVar14 << (uVar5 & 0x1f) | (local_130[0xc] >> 1) >> uVar18;
    local_130[0xe] =
         (*(int *)((int)local_130 + iVar11 + 0x38) << (uVar5 & 0x1f) | (uVar14 >> 1) >> uVar18) &
         0xffff;
    local_130[0xc] = local_130[0xc] << (uVar5 & 0x1f);
  }
  else {
    local_130[0xc] = local_130[0x1c] + local_130[0x2c];
    local_130[0xd] = local_130[0x1d] + uVar14 + (uint)(local_130[0xc] < local_130[0x1c]);
    uVar14 = (uint)(local_130[0xd] < local_130[0x1d]);
    if (local_130[0xd] == local_130[0x1d]) {
      uVar14 = (uint)(local_130[0xc] < local_130[0x1c]);
    }
    uVar14 = local_130[0x1e] + uVar5 + uVar14;
    local_130[0xe] = uVar14 & 0xffff;
    if ((uVar14 & 8) != 0) {
                    /* Unresolved local var: u80 sticky@[???] */
      uVar5 = local_130[0xd] * -0x80000000;
      uVar12 = uVar12 + 1;
      local_130[0xe] = local_130[0xe] >> 1;
      local_130[0xd] = local_130[0xd] >> 1 | uVar14 * -0x80000000;
      local_130[0xc] = local_130[0xc] >> 1 | uVar5 | local_130[0x1c] & 1;
    }
LAB_000682cc:
    if (0x7ffe < (int)uVar12) {
      local_40[1] = 0x80000000;
      local_38 = (ushort)uVar10 | 0x7fff;
      local_40[0] = 0;
      puVar9 = local_40;
      goto LAB_0006841c;
    }
  }
  uVar3 = (ushort)uVar10 & 0x8000;
  if ((int)uVar12 < 1) {
    local_130[1] = local_130[0xd];
    local_130[0] = local_130[0xc];
    local_130[2] = local_130[0xe];
    local_130[7] = 0;
    local_130[6] = 0;
    local_130[5] = 0;
    local_130[4] = 0;
    local_130[3] = 0;
    uVar12 = 4 - uVar12;
    uVar10 = uVar12 >> 3 & 0xc;
    uVar5 = uVar12 & 0x1f ^ 0x1f;
    uVar14 = *(uint *)((int)local_130 + uVar10 + 4);
    uVar18 = *(uint *)((int)local_130 + uVar10 + 8);
    local_30 = *(uint *)((int)local_130 + uVar10) >> (uVar12 & 0x1f) | (uVar14 << 1) << uVar5;
    local_2c = uVar14 >> (uVar12 & 0x1f) | (uVar18 << 1) << uVar5;
    local_28 = (ushort)(uVar18 >> (uVar12 & 0x1f)) |
               (ushort)((*(int *)((int)local_130 + uVar10 + 0xc) << 1) << uVar5) | uVar3;
    puVar9 = &local_30;
  }
  else {
    uVar5 = local_130[0xc] >> 3 | local_130[0xd] << 0x1d;
    uVar10 = local_130[0xd] >> 3 | local_130[0xe] << 0x1d;
    if ((local_130[0xc] & 7) == 4) {
      local_20 = uVar5 + (local_130[0xc] >> 3 & 1);
      uVar14 = uVar10 + (local_20 < uVar5);
      uVar8 = (ushort)(uVar14 < uVar10);
      if (local_20 < uVar5 == 0) {
        uVar8 = 0;
      }
      local_18 = ((ushort)uVar12 | uVar3) + uVar8;
    }
    else {
      local_20 = uVar5 + (4 < (local_130[0xc] & 7));
      uVar14 = uVar10 + (local_20 < uVar5);
      uVar8 = (ushort)(uVar14 < uVar10);
      if (local_20 < uVar5 == 0) {
        uVar8 = 0;
      }
      local_18 = ((ushort)uVar12 | uVar3) + uVar8;
    }
    local_1c = uVar14 | 0x80000000;
    puVar9 = &local_20;
  }
LAB_0006841c:
  puVar6[3] = puVar9[3];
  puVar6[2] = puVar9[2];
  puVar6[1] = puVar9[1];
  *puVar6 = *puVar9;
  return;
}

