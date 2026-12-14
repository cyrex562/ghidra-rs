
void __floatuneixf(u8 *a,usize bits)

{
  byte bVar1;
  int *piVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  short sVar7;
  uint in_a2;
  int iVar8;
  uint uVar9;
  uint uVar10;
  ushort uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint local_100 [53];
  uint local_2c;
  short local_28;
  uint local_20;
  uint local_1c;
  short local_18;
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (in_a2 == 0) {
    uVar12 = 1;
  }
  else {
    uVar9 = 1 << (0x20U - LZCOUNT(((in_a2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar12 = 8;
    if (uVar9 < 8) {
      uVar12 = uVar9;
    }
  }
  uVar4 = (((in_a2 & 0xfff8) >> 3) + (uint)((in_a2 & 7) != 0) + uVar12) - 1 & -uVar12 & 0xffff;
  uVar12 = uVar4 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  uVar9 = 0;
  uVar15 = 0;
  sVar7 = 0;
  switch(uVar12) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    uVar12 = *(uint *)bits;
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar12 == 0) {
      sVar7 = 0;
      uVar9 = 0;
      uVar15 = 0;
    }
    else {
      uVar4 = LZCOUNT(uVar12);
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar15 = uVar12 << (uVar4 & 0x1f) | 0x80000000;
      uVar9 = 0;
      sVar7 = ((ushort)uVar4 ^ 0x1f) + (short)((uVar12 >> 1) >> (~uVar4 & 0x1f)) + 0x3fff;
    }
    break;
  case 2:
    local_100[0x11] = *(int *)(bits + 4);
    local_100[0x10] = *(uint *)bits;
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (local_100[0x10] == 0 && local_100[0x11] == 0) {
      sVar7 = 0;
      uVar9 = 0;
      uVar15 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_100[0x13] = 0;
      local_100[0x12] = 0;
      local_100[0xf] = 0;
      local_100[0xe] = 0;
      local_100[0xd] = 0;
      local_100[0xc] = 0;
      uVar12 = LZCOUNT(local_100[0x10]) + 0x20;
      if (local_100[0x11] != 0) {
        uVar12 = LZCOUNT(local_100[0x11]);
      }
      uVar5 = uVar12 & 0x1f ^ 0x1f;
      iVar8 = -(uVar12 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_100 + iVar8 + 0x40);
      uVar4 = *(uint *)((int)local_100 + iVar8 + 0x44);
      uVar15 = uVar4 << (uVar12 & 0x1f) | (uVar9 >> 1) >> uVar5 | 0x80000000;
      uVar9 = uVar9 << (uVar12 & 0x1f);
      sVar7 = ((ushort)(*(int *)((int)local_100 + iVar8 + 0x48) << (uVar12 & 0x1f)) |
              (ushort)((uVar4 >> 1) >> uVar5)) + 0x3fff + ((ushort)uVar12 ^ 0x3f);
    }
    break;
  case 3:
    local_100[0x1e] = *(uint *)(bits + 8);
    local_100[0x1c] = *(uint *)bits;
    local_100[0x1d] = *(uint *)(bits + 4);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_100[0x1c] == 0 && local_100[0x1e] == 0) && local_100[0x1d] == 0) {
      sVar7 = 0;
      uVar9 = 0;
      uVar15 = 0;
    }
    else {
      iVar8 = LZCOUNT(local_100[0x1c]) + 0x20;
      if (local_100[0x1d] != 0) {
        iVar8 = LZCOUNT(local_100[0x1d]);
      }
      uVar12 = iVar8 + 0x40;
      if (local_100[0x1e] != 0) {
        uVar12 = LZCOUNT(local_100[0x1e]) + 0x20;
      }
      if ((uVar12 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_100[0x1a] = local_100[0x1e];
        uVar4 = uVar12 ^ 0x40;
        local_100[0x19] = local_100[0x1d];
        local_100[0x18] = local_100[0x1c];
        local_100[0x17] = 0;
        local_100[0x16] = 0;
        local_100[0x15] = 0;
        local_100[0x14] = 0;
        uVar13 = uVar4 & 0x1f ^ 0x1f;
        iVar8 = -(uVar4 >> 3 & 0xc);
        uVar5 = *(uint *)((int)local_100 + iVar8 + 100);
        uVar15 = *(uint *)((int)local_100 + iVar8 + 0x60);
        uVar9 = uVar15 << (uVar4 & 0x1f);
        uVar11 = (ushort)(*(int *)((int)local_100 + iVar8 + 0x68) << (uVar4 & 0x1f)) |
                 (ushort)((uVar5 >> 1) >> uVar13);
        uVar15 = uVar5 << (uVar4 & 0x1f) | (uVar15 >> 1) >> uVar13;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar4 = uVar12 ^ 0x3f;
        local_100[0x23] = 0;
        local_100[0x22] = 0;
        local_100[0x21] = 0;
        local_100[0x20] = 0;
        local_100[0x1f] = 0;
        uVar15 = uVar4 >> 3 & 0xc;
        uVar13 = uVar4 & 0x1f ^ 0x1f;
        uVar3 = *(uint *)((int)local_100 + uVar15 + 0x74);
        uVar5 = *(uint *)((int)local_100 + uVar15 + 0x78);
        uVar9 = 0x40 - LZCOUNT(~local_100[0x1d] & local_100[0x1d] - 1);
        if (local_100[0x1c] != 0) {
          uVar9 = 0x20 - LZCOUNT(~local_100[0x1c] & local_100[0x1c] - 1);
        }
        uVar10 = (*(uint *)((int)local_100 + uVar15 + 0x70) >> (uVar4 & 0x1f) |
                 (uVar3 << 1) << uVar13) + 1;
        uVar3 = (uVar3 >> (uVar4 & 0x1f) | (uVar5 << 1) << uVar13) + (uint)(uVar10 == 0);
        iVar8 = 0x40;
        if (local_100[0x1e] != 0) {
          iVar8 = 0x20 - LZCOUNT(~local_100[0x1e] & local_100[0x1e] - 1);
        }
        uVar13 = (uVar5 >> (uVar4 & 0x1f) |
                 (*(int *)((int)local_100 + uVar15 + 0x7c) << 1) << uVar13) +
                 (uint)(uVar10 == 0 && uVar3 == 0);
        uVar15 = uVar3 >> 1 | uVar13 * -0x80000000;
        uVar5 = iVar8 + 0x40;
        if (local_100[0x1c] != 0 || local_100[0x1d] != 0) {
          uVar5 = uVar9;
        }
        uVar9 = (uVar10 >> 1 | uVar3 * -0x80000000) & ~(uint)(uVar5 == (uVar4 & 0x7f));
        uVar11 = (ushort)((uVar13 & 0xfffe) >> 1);
      }
      uVar15 = uVar15 | 0x80000000;
      sVar7 = (short)(uVar12 ^ 0x7f) + uVar11 + 0x3fff;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    local_100[0x2f] = *(uint *)(bits + 0xc);
    local_100[0x2d] = *(uint *)(bits + 4);
    local_100[0x2e] = *(uint *)(bits + 8);
    local_100[0x2c] = *(uint *)bits;
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_100[0x2c] == 0 && local_100[0x2e] == 0) &&
        (local_100[0x2d] == 0 && local_100[0x2f] == 0)) {
      sVar7 = 0;
      uVar9 = 0;
      uVar15 = 0;
    }
    else {
      uVar12 = LZCOUNT(local_100[0x2e]) + 0x20;
      if (local_100[0x2f] != 0) {
        uVar12 = LZCOUNT(local_100[0x2f]);
      }
      iVar8 = LZCOUNT(local_100[0x2c]) + 0x20;
      if (local_100[0x2d] != 0) {
        iVar8 = LZCOUNT(local_100[0x2d]);
      }
      uVar4 = iVar8 + 0x40;
      if (local_100[0x2e] != 0 || local_100[0x2f] != 0) {
        uVar4 = uVar12;
      }
      if ((uVar4 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_100[0x2a] = local_100[0x2e];
        uVar15 = uVar4 ^ 0x40;
        local_100[0x28] = local_100[0x2c];
        local_100[0x29] = local_100[0x2d];
        local_100[0x27] = 0;
        local_100[0x26] = 0;
        local_100[0x25] = 0;
        local_100[0x24] = 0;
        uVar13 = uVar15 & 0x1f ^ 0x1f;
        iVar8 = -(uVar15 >> 3 & 0xc);
        uVar5 = *(uint *)((int)local_100 + iVar8 + 0xa4);
        uVar12 = *(uint *)((int)local_100 + iVar8 + 0xa0);
        uVar9 = uVar12 << (uVar15 & 0x1f);
        uVar11 = (ushort)(*(int *)((int)local_100 + iVar8 + 0xa8) << (uVar15 & 0x1f)) |
                 (ushort)((uVar5 >> 1) >> uVar13);
        uVar15 = uVar5 << (uVar15 & 0x1f) | (uVar12 >> 1) >> uVar13;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar9 = uVar4 ^ 0x3f;
        local_100[0x33] = 0;
        local_100[0x32] = 0;
        local_100[0x31] = 0;
        local_100[0x30] = 0;
        uVar15 = uVar9 >> 3 & 0xc;
        uVar13 = uVar9 & 0x1f ^ 0x1f;
        uVar5 = *(uint *)((int)local_100 + uVar15 + 0xb4);
        uVar3 = *(uint *)((int)local_100 + uVar15 + 0xb8);
        uVar12 = 0x40 - LZCOUNT(~local_100[0x2d] & local_100[0x2d] - 1);
        if (local_100[0x2c] != 0) {
          uVar12 = 0x20 - LZCOUNT(~local_100[0x2c] & local_100[0x2c] - 1);
        }
        uVar10 = (*(uint *)((int)local_100 + uVar15 + 0xb0) >> (uVar9 & 0x1f) |
                 (uVar5 << 1) << uVar13) + 1;
        iVar8 = 0x40 - LZCOUNT(~local_100[0x2f] & local_100[0x2f] - 1);
        if (local_100[0x2e] != 0) {
          iVar8 = 0x20 - LZCOUNT(~local_100[0x2e] & local_100[0x2e] - 1);
        }
        uVar16 = (uVar5 >> (uVar9 & 0x1f) | (uVar3 << 1) << uVar13) + (uint)(uVar10 == 0);
        uVar5 = iVar8 + 0x40;
        if (local_100[0x2c] != 0 || local_100[0x2d] != 0) {
          uVar5 = uVar12;
        }
        uVar12 = (uVar3 >> (uVar9 & 0x1f) |
                 (*(int *)((int)local_100 + uVar15 + 0xbc) << 1) << uVar13) +
                 (uint)(uVar10 == 0 && uVar16 == 0);
        uVar15 = uVar16 >> 1 | uVar12 * -0x80000000;
        uVar9 = (uVar10 >> 1 | uVar16 * -0x80000000) & ~(uint)(uVar5 == (uVar9 & 0x7f));
        uVar11 = (ushort)((uVar12 & 0xfffe) >> 1);
      }
      uVar15 = uVar15 | 0x80000000;
      sVar7 = (short)(uVar4 ^ 0x7f) + uVar11 + 0x3fff;
    }
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    if (uVar4 == 0) {
      iVar8 = 0;
    }
    else {
      piVar2 = (int *)(uVar4 + bits);
      iVar8 = 0;
      do {
        uVar12 = uVar12 - 1;
        piVar2 = piVar2 + -1;
                    /* Unresolved local var: u32 l@[???] */
        iVar8 = LZCOUNT(*piVar2) + iVar8;
        if (*piVar2 != 0) break;
      } while (uVar12 != 0);
    }
    uVar12 = uVar4 * 8 - iVar8;
    uVar9 = uVar12 - 0x42;
    if (uVar12 < uVar9) {
      uVar9 = 0;
    }
    uVar12 = uVar9 >> 5;
    if (uVar12 != 0) {
      iVar8 = uVar12 << 2;
      piVar2 = (int *)bits;
      do {
        if (*piVar2 != 0) {
          uVar12 = 1;
          goto LAB_0006b0a0;
        }
        iVar8 = iVar8 + -4;
        piVar2 = piVar2 + 1;
      } while (iVar8 != 0);
    }
    uVar12 = (uint)((*(uint *)(bits + uVar12 * 4) & ~(-1 << (uVar9 & 0x1f))) != 0);
LAB_0006b0a0:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u66 val@[???] */
    uVar15 = uVar9 & 7;
    if (uVar4 == 0) {
      bits = 1;
    }
    puVar6 = (uint *)(bits + (uVar9 >> 3));
                    /* Unresolved local var: u72 little_val@[???] */
    bVar1 = (byte)puVar6[2] >> uVar15;
    uVar4 = puVar6[1] >> uVar15 | ((uint)(byte)puVar6[2] << 1) << (~uVar15 & 0x1f);
    uVar5 = *puVar6 >> uVar15 | (puVar6[1] << 1) << (uVar15 ^ 0x1f);
    if (uVar15 == 7) {
                    /* Unresolved local var: u7 tail_bits@[???]
                       Unresolved local var: u8 tail_byte@[???]
                       Unresolved local var: u66 tail_truncated@[???] */
      uVar15 = ((uint)*(byte *)((int)puVar6 + 9) << 1 | (uint)bVar1) & 3;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
      if (((uVar5 == 0 && uVar12 == 0) && uVar15 == 0) && uVar4 == 0) goto LAB_0006b1dc;
LAB_0006b120:
      uVar5 = uVar5 | uVar12;
      iVar8 = LZCOUNT(uVar5) + 0x20;
      if (uVar4 != 0) {
        iVar8 = LZCOUNT(uVar4);
      }
      uVar12 = iVar8 + 0x40;
      if (uVar15 != 0) {
        uVar12 = LZCOUNT(uVar15) + 0x20;
      }
      if ((uVar12 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_100[2] = uVar15;
        uVar15 = uVar12 ^ 0x40;
        local_100[1] = uVar4;
        local_100[0] = uVar5;
        uVar5 = uVar15 & 0x1f ^ 0x1f;
        iVar8 = -(uVar15 >> 3 & 0xc);
        uVar4 = *(uint *)((int)local_100 + iVar8 + 4);
        local_100[0x34] = *(uint *)((int)local_100 + iVar8) << (uVar15 & 0x1f);
        uVar11 = (ushort)(*(int *)((int)local_100 + iVar8 + 8) << (uVar15 & 0x1f)) |
                 (ushort)((uVar4 >> 1) >> uVar5);
        uVar10 = uVar4 << (uVar15 & 0x1f) | (*(uint *)((int)local_100 + iVar8) >> 1) >> uVar5;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar3 = uVar12 ^ 0x3f;
        local_100[4] = uVar5;
        local_100[5] = uVar4;
        local_100[6] = uVar15;
        local_100[0xb] = 0;
        local_100[10] = 0;
        local_100[9] = 0;
        local_100[8] = 0;
        local_100[7] = 0;
        uVar10 = uVar3 >> 3 & 0xc;
        uVar17 = uVar3 & 0x1f ^ 0x1f;
        uVar18 = *(uint *)((int)local_100 + uVar10 + 0x14);
        uVar16 = *(uint *)((int)local_100 + uVar10 + 0x18);
        uVar13 = 0x40 - LZCOUNT(~uVar4 & uVar4 - 1);
        if (uVar5 != 0) {
          uVar13 = 0x20 - LZCOUNT(~uVar5 & uVar5 - 1);
        }
        uVar14 = (*(uint *)((int)local_100 + uVar10 + 0x10) >> (uVar3 & 0x1f) |
                 (uVar18 << 1) << uVar17) + 1;
        uVar18 = (uVar18 >> (uVar3 & 0x1f) | (uVar16 << 1) << uVar17) + (uint)(uVar14 == 0);
        iVar8 = 0x40;
        if (uVar15 != 0) {
          iVar8 = 0x20 - LZCOUNT(~uVar15 & uVar15 - 1);
        }
        uVar16 = (uVar16 >> (uVar3 & 0x1f) |
                 (*(int *)((int)local_100 + uVar10 + 0x1c) << 1) << uVar17) +
                 (uint)(uVar14 == 0 && uVar18 == 0);
        uVar10 = uVar18 >> 1 | uVar16 * -0x80000000;
        uVar15 = iVar8 + 0x40;
        if (uVar5 != 0 || uVar4 != 0) {
          uVar15 = uVar13;
        }
        local_100[0x34] = (uVar14 >> 1 | uVar18 * -0x80000000) & ~(uint)(uVar15 == (uVar3 & 0x7f));
        uVar11 = (ushort)((uVar16 & 0xfffe) >> 1);
      }
      local_2c = uVar10 | 0x80000000;
      local_28 = (short)(uVar12 ^ 0x7f) + uVar11 + 0x3fff;
      uVar4 = uVar10;
    }
    else {
      uVar15 = bVar1 & 3;
      if (((uVar5 != 0 || uVar12 != 0) || (bVar1 & 3) != 0) || uVar4 != 0) goto LAB_0006b120;
LAB_0006b1dc:
      local_100[0x34] = 0;
      local_28 = 0;
      local_2c = 0;
    }
    ldexp__func_42((f80)CONCAT28((short)uVar9,CONCAT44(local_100 + 0x34,&local_20)),uVar4);
    uVar9 = local_20;
    uVar15 = local_1c;
    sVar7 = local_18;
  }
  *(uint *)(a + 4) = uVar15;
  *(uint *)a = uVar9;
  *(short *)(a + 8) = sVar7;
  return;
}

