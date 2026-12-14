
void __floateixf(u8 *a,usize bits)

{
  bool bVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint in_a2;
  int iVar7;
  uint uVar8;
  uint *puVar9;
  ushort uVar10;
  int iVar11;
  int *piVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint local_128 [17];
  uint local_e4 [44];
  uint local_34;
  ushort local_30;
  uint local_28;
  uint local_24;
  ushort local_20;
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (in_a2 == 0) {
    uVar3 = 1;
  }
  else {
    uVar8 = 1 << (0x20U - LZCOUNT(((in_a2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar3 = 8;
    if (uVar8 < 8) {
      uVar3 = uVar8;
    }
  }
  uVar4 = (((in_a2 & 0xfff8) >> 3) + (uint)((in_a2 & 7) != 0) + uVar3) - 1 & -uVar3 & 0xffff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  uVar3 = 0;
  uVar8 = 0;
  uVar10 = 0;
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    uVar4 = *(uint *)bits;
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar4 == 0) {
      uVar10 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
      uVar14 = (uVar4 ^ (int)uVar4 >> 0x1f) - ((int)uVar4 >> 0x1f);
      uVar6 = LZCOUNT(uVar14);
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar8 = uVar14 << (uVar6 & 0x1f) | 0x80000000;
      uVar3 = 0;
      uVar10 = ((ushort)uVar6 ^ 0x1f) + (short)((uVar14 >> 1) >> (~uVar6 & 0x1f)) + 0x3fff |
               (ushort)((int)uVar4 >> 0x1f) & 0x8000;
    }
    break;
  case 2:
    iVar7 = *(int *)(bits + 4);
    iVar11 = *(int *)bits;
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (iVar11 == 0 && iVar7 == 0) {
      uVar10 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_e4[10] = 0;
      local_e4[9] = 0;
      local_e4[6] = 0;
      local_e4[5] = 0;
      local_e4[4] = 0;
      local_e4[3] = 0;
      local_e4[7] = iVar11;
      if (iVar7 < 0) {
        local_e4[7] = -iVar11;
      }
      local_e4[8] = iVar7;
      if (iVar7 < 0) {
        local_e4[8] = -(iVar7 + (uint)(iVar11 != 0));
      }
      uVar4 = LZCOUNT(local_e4[7]) + 0x20;
      if (local_e4[8] != 0) {
        uVar4 = LZCOUNT(local_e4[8]);
      }
      uVar6 = uVar4 & 0x1f ^ 0x1f;
      iVar11 = -(uVar4 >> 3 & 0xc);
      uVar8 = *(uint *)((int)local_e4 + iVar11 + 0x1c);
      uVar14 = *(uint *)((int)local_e4 + iVar11 + 0x20);
      uVar3 = uVar8 << (uVar4 & 0x1f);
      uVar8 = uVar14 << (uVar4 & 0x1f) | (uVar8 >> 1) >> uVar6 | 0x80000000;
      uVar10 = ((ushort)(*(int *)((int)local_e4 + iVar11 + 0x24) << (uVar4 & 0x1f)) |
               (ushort)((uVar14 >> 1) >> uVar6)) + ((ushort)uVar4 ^ 0x3f) + 0x3fff |
               (ushort)((uint)iVar7 >> 0x10) & 0x8000;
    }
    break;
  case 3:
    uVar4 = *(uint *)(bits + 8);
    uVar8 = *(uint *)bits;
    uVar3 = *(uint *)(bits + 4);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar8 == 0 && uVar4 == 0) && uVar3 == 0) {
      uVar10 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
      uVar6 = (int)uVar4 >> 0x1f;
      uVar14 = (uint)(uVar3 != 0);
      if (uVar3 == 0) {
        uVar14 = (uint)(uVar8 != 0);
      }
      local_e4[0x13] = uVar8;
      if ((int)uVar6 < 0) {
        local_e4[0x13] = -uVar8;
      }
      local_e4[0x14] = uVar3;
      local_e4[0x15] = uVar4;
      local_e4[0x16] = uVar6;
      if ((int)uVar6 < 0) {
        local_e4[0x14] = -(uVar3 + (uVar8 != 0));
        local_e4[0x15] = -uVar4 - uVar14;
        local_e4[0x16] = -(uVar6 + (uVar4 != 0) + (uint)(-uVar4 < uVar14));
      }
      iVar7 = LZCOUNT(local_e4[0x13]) + 0x20;
      if (local_e4[0x14] != 0) {
        iVar7 = LZCOUNT(local_e4[0x14]);
      }
      uVar14 = LZCOUNT(local_e4[0x15]) + 0x20;
      if (local_e4[0x16] != 0) {
        uVar14 = LZCOUNT(local_e4[0x16]);
      }
      uVar13 = iVar7 + 0x40;
      if (local_e4[0x15] != 0 || local_e4[0x16] != 0) {
        uVar13 = uVar14;
      }
      if ((uVar13 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        uVar14 = uVar13 ^ 0x40;
        local_e4[0xf] = local_e4[0x13];
        local_e4[0x10] = local_e4[0x14];
        local_e4[0x11] = local_e4[0x15];
        local_e4[0xe] = 0;
        local_e4[0xd] = 0;
        local_e4[0xc] = 0;
        local_e4[0xb] = 0;
        uVar15 = uVar14 & 0x1f ^ 0x1f;
        iVar7 = -(uVar14 >> 3 & 0xc);
        uVar6 = *(uint *)((int)local_e4 + iVar7 + 0x40);
        uVar8 = *(uint *)((int)local_e4 + iVar7 + 0x3c);
        uVar3 = uVar8 << (uVar14 & 0x1f);
        uVar10 = (ushort)(*(int *)((int)local_e4 + iVar7 + 0x44) << (uVar14 & 0x1f)) |
                 (ushort)((uVar6 >> 1) >> uVar15);
        uVar8 = uVar6 << (uVar14 & 0x1f) | (uVar8 >> 1) >> uVar15;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar15 = uVar13 ^ 0x3f;
        local_e4[0x1a] = 0;
        local_e4[0x19] = 0;
        local_e4[0x18] = 0;
        local_e4[0x17] = 0;
        uVar18 = uVar15 >> 3 & 0xc;
        uVar19 = uVar15 & 0x1f ^ 0x1f;
        uVar20 = *(uint *)((int)local_e4 + uVar18 + 0x54);
        uVar16 = *(uint *)((int)local_e4 + uVar18 + 0x50);
        uVar14 = 0x40 - LZCOUNT(~uVar3 & uVar3 - 1);
        if (uVar8 != 0) {
          uVar14 = 0x20 - LZCOUNT(~uVar8 & uVar8 - 1);
        }
        uVar5 = (*(uint *)((int)local_e4 + uVar18 + 0x4c) >> (uVar15 & 0x1f) |
                (uVar16 << 1) << uVar19) + 1;
        iVar7 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
        if (uVar4 != 0) {
          iVar7 = 0x20 - LZCOUNT(~uVar4 & uVar4 - 1);
        }
        uVar16 = (uVar16 >> (uVar15 & 0x1f) | (uVar20 << 1) << uVar19) + (uint)(uVar5 == 0);
        uVar6 = iVar7 + 0x40;
        if (uVar8 != 0 || uVar3 != 0) {
          uVar6 = uVar14;
        }
        uVar14 = (uVar20 >> (uVar15 & 0x1f) |
                 (*(int *)((int)local_e4 + uVar18 + 0x58) << 1) << uVar19) +
                 (uint)(uVar5 == 0 && uVar16 == 0);
        uVar3 = (uVar5 >> 1 | uVar16 * -0x80000000) & ~(uint)(uVar6 == (uVar15 & 0x7f));
        uVar8 = uVar16 >> 1 | uVar14 * -0x80000000;
        uVar10 = (ushort)((uVar14 & 0xfffe) >> 1);
      }
      uVar8 = uVar8 | 0x80000000;
      uVar10 = (short)(uVar13 ^ 0x7f) + uVar10 + 0x3fff | (ushort)(uVar4 >> 0x10) & 0x8000;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    uVar14 = *(uint *)(bits + 0xc);
    uVar4 = *(uint *)(bits + 4);
    uVar8 = *(uint *)(bits + 8);
    uVar3 = *(uint *)bits;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar3 == 0 && uVar8 == 0) && (uVar4 == 0 && uVar14 == 0)) {
      uVar10 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
      uVar6 = (uint)(uVar4 != 0);
      if (uVar4 == 0) {
        uVar6 = (uint)(uVar3 != 0);
      }
      local_e4[0x23] = uVar3;
      if ((int)uVar14 < 0) {
        local_e4[0x23] = -uVar3;
      }
      local_e4[0x24] = uVar4;
      local_e4[0x25] = uVar8;
      local_e4[0x26] = uVar14;
      if ((int)uVar14 < 0) {
        local_e4[0x24] = -(uVar4 + (uVar3 != 0));
        local_e4[0x25] = -uVar8 - uVar6;
        local_e4[0x26] = -(uVar14 + (uVar8 != 0) + (uint)(-uVar8 < uVar6));
      }
      iVar7 = LZCOUNT(local_e4[0x23]) + 0x20;
      if (local_e4[0x24] != 0) {
        iVar7 = LZCOUNT(local_e4[0x24]);
      }
      uVar6 = LZCOUNT(local_e4[0x25]) + 0x20;
      if (local_e4[0x26] != 0) {
        uVar6 = LZCOUNT(local_e4[0x26]);
      }
      uVar13 = iVar7 + 0x40;
      if (local_e4[0x25] != 0 || local_e4[0x26] != 0) {
        uVar13 = uVar6;
      }
      if ((uVar13 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        uVar4 = uVar13 ^ 0x40;
        local_e4[0x1f] = local_e4[0x23];
        local_e4[0x20] = local_e4[0x24];
        local_e4[0x21] = local_e4[0x25];
        local_e4[0x1e] = 0;
        local_e4[0x1d] = 0;
        local_e4[0x1c] = 0;
        local_e4[0x1b] = 0;
        uVar15 = uVar4 & 0x1f ^ 0x1f;
        iVar7 = -(uVar4 >> 3 & 0xc);
        uVar6 = *(uint *)((int)local_e4 + iVar7 + 0x80);
        uVar8 = *(uint *)((int)local_e4 + iVar7 + 0x7c);
        uVar3 = uVar8 << (uVar4 & 0x1f);
        uVar10 = (ushort)(*(int *)((int)local_e4 + iVar7 + 0x84) << (uVar4 & 0x1f)) |
                 (ushort)((uVar6 >> 1) >> uVar15);
        uVar8 = uVar6 << (uVar4 & 0x1f) | (uVar8 >> 1) >> uVar15;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar15 = uVar13 ^ 0x3f;
        local_e4[0x2a] = 0;
        local_e4[0x29] = 0;
        local_e4[0x28] = 0;
        local_e4[0x27] = 0;
        uVar18 = uVar15 >> 3 & 0xc;
        uVar19 = uVar15 & 0x1f ^ 0x1f;
        uVar20 = *(uint *)((int)local_e4 + uVar18 + 0x94);
        uVar16 = *(uint *)((int)local_e4 + uVar18 + 0x90);
        uVar6 = 0x40 - LZCOUNT(~uVar4 & uVar4 - 1);
        if (uVar3 != 0) {
          uVar6 = 0x20 - LZCOUNT(~uVar3 & uVar3 - 1);
        }
        uVar5 = (*(uint *)((int)local_e4 + uVar18 + 0x8c) >> (uVar15 & 0x1f) |
                (uVar16 << 1) << uVar19) + 1;
        iVar7 = 0x40 - LZCOUNT(~uVar14 & uVar14 - 1);
        if (uVar8 != 0) {
          iVar7 = 0x20 - LZCOUNT(~uVar8 & uVar8 - 1);
        }
        uVar16 = (uVar16 >> (uVar15 & 0x1f) | (uVar20 << 1) << uVar19) + (uint)(uVar5 == 0);
        uVar8 = iVar7 + 0x40;
        if (uVar3 != 0 || uVar4 != 0) {
          uVar8 = uVar6;
        }
        uVar4 = (uVar20 >> (uVar15 & 0x1f) |
                (*(int *)((int)local_e4 + uVar18 + 0x98) << 1) << uVar19) +
                (uint)(uVar5 == 0 && uVar16 == 0);
        uVar3 = (uVar5 >> 1 | uVar16 * -0x80000000) & ~(uint)(uVar8 == (uVar15 & 0x7f));
        uVar8 = uVar16 >> 1 | uVar4 * -0x80000000;
        uVar10 = (ushort)((uVar4 & 0xfffe) >> 1);
      }
      uVar8 = uVar8 | 0x80000000;
      uVar10 = (short)(uVar13 ^ 0x7f) + uVar10 + 0x3fff | (ushort)(uVar14 >> 0x10) & 0x8000;
    }
    break;
  default:
                    /* Unresolved local var: usize clsb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    if (uVar4 == 0) {
      iVar7 = 0;
    }
    else {
      iVar11 = (uVar4 >> 2) - 1;
      iVar7 = 0;
      puVar9 = (uint *)(bits + iVar11 * 4);
      uVar3 = *puVar9;
      do {
                    /* Unresolved local var: u32 l@[???] */
        iVar7 = LZCOUNT(*puVar9 ^ (int)uVar3 >> 0x1f) + iVar7;
        if (*puVar9 != (int)uVar3 >> 0x1f) break;
        puVar9 = puVar9 + -1;
        bVar1 = iVar11 != 0;
        iVar11 = iVar11 + -1;
      } while (bVar1);
    }
    uVar3 = (uVar4 << 3 | 1) - iVar7;
    uVar8 = uVar3 - 0x43;
    if (uVar3 < uVar8) {
      uVar8 = 0;
    }
    uVar3 = uVar8 >> 5;
    if (uVar3 != 0) {
      iVar7 = uVar3 << 2;
      piVar12 = (int *)bits;
      do {
        if (*piVar12 != 0) {
          uVar3 = 1;
          goto LAB_0006e6f8;
        }
        iVar7 = iVar7 + -4;
        piVar12 = piVar12 + 1;
      } while (iVar7 != 0);
    }
    uVar3 = (uint)((*(uint *)(bits + uVar3 * 4) & ~(-1 << (uVar8 & 0x1f))) != 0);
LAB_0006e6f8:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u67 val@[???] */
    uVar14 = uVar8 & 7;
    if (uVar4 == 0) {
      bits = 1;
    }
    puVar9 = (uint *)(bits + (uVar8 >> 3));
                    /* Unresolved local var: u72 little_val@[???] */
    uVar6 = *puVar9 >> uVar14 | (puVar9[1] << 1) << (uVar14 ^ 0x1f);
    uVar4 = puVar9[1] >> uVar14 | ((uint)(byte)puVar9[2] << 1) << (~uVar14 & 0x1f);
    bVar2 = (byte)puVar9[2] >> uVar14;
    if (uVar14 < 6) {
      uVar14 = bVar2 & 7;
      if (((uVar6 == 0 && uVar3 == 0) && (bVar2 & 7) == 0) && uVar4 == 0) goto LAB_0006e90c;
LAB_0006e7d8:
      uVar6 = uVar6 | uVar3;
      uVar13 = (int)(uVar14 << 0x1d) >> 0x1d;
      uVar15 = (int)(uVar14 << 0x1d) >> 0x1f;
      uVar3 = (uint)(uVar4 != 0);
      if (uVar4 == 0) {
        uVar3 = (uint)(uVar6 != 0);
      }
      bVar1 = (int)uVar15 < 0;
      uVar16 = uVar13;
      if (bVar1) {
        uVar16 = -uVar13 - uVar3;
      }
      uVar18 = uVar4;
      if (bVar1) {
        uVar18 = -(uVar4 + (uVar6 != 0));
      }
      uVar20 = uVar6;
      uVar19 = uVar15;
      if (bVar1) {
        uVar20 = -uVar6;
        uVar19 = -(uVar15 + (uVar14 != 0) + (uint)(-uVar13 < uVar3));
      }
      uVar3 = LZCOUNT(uVar16) + 0x20;
      if (uVar19 != 0) {
        uVar3 = LZCOUNT(uVar19);
      }
      iVar7 = LZCOUNT(uVar20) + 0x20;
      if (uVar18 != 0) {
        iVar7 = LZCOUNT(uVar18);
      }
      uVar5 = iVar7 + 0x40;
      if (uVar16 != 0 || uVar19 != 0) {
        uVar5 = uVar3;
      }
      uVar3 = uVar5 ^ 0x7f;
      if (uVar3 < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        uVar5 = uVar5 ^ 0x40;
        local_128[2] = uVar16;
        local_128[0] = uVar20;
        local_128[1] = uVar18;
        uVar6 = uVar5 & 0x1f ^ 0x1f;
        iVar7 = -(uVar5 >> 3 & 0xc);
        uVar4 = *(uint *)((int)local_128 + iVar7 + 4);
        local_e4[0x2b] = *(uint *)((int)local_128 + iVar7) << (uVar5 & 0x1f);
        uVar10 = (ushort)(*(int *)((int)local_128 + iVar7 + 8) << (uVar5 & 0x1f)) |
                 (ushort)((uVar4 >> 1) >> uVar6);
        local_34 = uVar4 << (uVar5 & 0x1f) | (*(uint *)((int)local_128 + iVar7) >> 1) >> uVar6;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        uVar5 = uVar5 ^ 0x3f;
        local_128[5] = uVar18;
        local_128[7] = uVar19;
        local_128[4] = uVar20;
        local_128[6] = uVar16;
        local_128[0xb] = 0;
        local_128[10] = 0;
        local_128[9] = 0;
        local_128[8] = 0;
        uVar20 = uVar5 >> 3 & 0xc;
        uVar19 = uVar5 & 0x1f ^ 0x1f;
        uVar18 = *(uint *)((int)local_128 + uVar20 + 0x14);
        uVar21 = *(uint *)((int)local_128 + uVar20 + 0x18);
        uVar16 = 0x40 - LZCOUNT(~uVar4 & uVar4 - 1);
        if (uVar6 != 0) {
          uVar16 = 0x20 - LZCOUNT(~uVar6 & uVar6 - 1);
        }
        uVar17 = (*(uint *)((int)local_128 + uVar20 + 0x10) >> (uVar5 & 0x1f) |
                 (uVar18 << 1) << uVar19) + 1;
        uVar18 = (uVar18 >> (uVar5 & 0x1f) | (uVar21 << 1) << uVar19) + (uint)(uVar17 == 0);
        iVar7 = 0x40 - LZCOUNT(~uVar15 & uVar15 - 1);
        if (uVar14 != 0) {
          iVar7 = 0x20 - LZCOUNT(~uVar13 & uVar13 - 1);
        }
        uVar13 = iVar7 + 0x40;
        if (uVar6 != 0 || uVar4 != 0) {
          uVar13 = uVar16;
        }
        local_e4[0x2b] = (uVar17 >> 1 | uVar18 * -0x80000000) & ~(uint)(uVar13 == (uVar5 & 0x7f));
        uVar4 = (uVar21 >> (uVar5 & 0x1f) |
                (*(int *)((int)local_128 + uVar20 + 0x1c) << 1) << uVar19) +
                (uint)(uVar17 == 0 && uVar18 == 0);
        local_34 = uVar18 >> 1 | uVar4 * -0x80000000;
        uVar10 = (ushort)((uVar4 & 0xfffe) >> 1);
      }
      local_34 = local_34 | 0x80000000;
      local_30 = (short)uVar3 + uVar10 + 0x3fff | (ushort)((uVar14 & 4) << 0xd);
    }
    else {
                    /* Unresolved local var: u7 tail_bits@[???] */
      local_e4[2] = 0;
      local_e4[1] = 0;
      local_e4[0] = 0;
      local_128[0xf] = 0;
      local_128[0xe] = 0;
      local_128[0xd] = 0;
      local_128[0xc] = 0;
      uVar14 = 0x43 - (uVar8 + 3 & 7);
      local_128[0x10] = (uint)*(byte *)((int)puVar9 + 9);
      iVar7 = -(uVar14 >> 3 & 0xc);
      uVar14 = (*(int *)((int)local_e4 + iVar7 + 4) << (uVar14 & 0x1f) |
                (*(uint *)((int)local_e4 + iVar7) >> 1) >> (uVar14 & 0x1f ^ 0x1f) | (uint)bVar2) & 7
      ;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
      if (((uVar6 != 0 || uVar3 != 0) || uVar14 != 0) || uVar4 != 0) goto LAB_0006e7d8;
LAB_0006e90c:
      local_e4[0x2b] = 0;
      local_30 = 0;
      local_34 = 0;
    }
    ldexp__func_42((f80)CONCAT28((short)uVar8,CONCAT44(local_e4 + 0x2b,&local_28)),uVar3);
    uVar3 = local_28;
    uVar8 = local_24;
    uVar10 = local_20;
  }
  *(uint *)(a + 4) = uVar8;
  *(uint *)a = uVar3;
  *(ushort *)(a + 8) = uVar10;
  return;
}

