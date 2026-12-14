
void __floateitf(u8 *a,usize bits)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  ushort *puVar7;
  uint uVar8;
  uint in_a2;
  int iVar9;
  uint uVar10;
  uint *puVar11;
  int iVar12;
  int *piVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  undefined1 x [16];
  uint auStackY_310 [128];
  uint in_stack_fffffef0;
  uint local_10c [16];
  uint local_cc [36];
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (in_a2 == 0) {
    uVar2 = 1;
  }
  else {
    uVar10 = 1 << (0x20U - LZCOUNT(((in_a2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar2 = 8;
    if (uVar10 < 8) {
      uVar2 = uVar10;
    }
  }
  uVar6 = (((in_a2 & 0xfff8) >> 3) + (uint)((in_a2 & 7) != 0) + uVar2) - 1 & -uVar2 & 0xffff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  uVar2 = 0;
  uVar10 = 0;
  uVar3 = 0;
  uVar8 = 0;
  switch(uVar6 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    uVar2 = *(uint *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar2 == 0) {
      uVar10 = 0;
      uVar2 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_cc[2] = 0;
      local_cc[1] = 0;
      local_cc[0] = 0;
      local_10c[0xe] = 0;
      local_10c[0xd] = 0;
      local_10c[0xc] = 0;
      local_10c[0xb] = 0;
      uVar3 = 0;
      local_10c[0xf] = (uVar2 ^ (int)uVar2 >> 0x1f) - ((int)uVar2 >> 0x1f);
      uVar14 = LZCOUNT(local_10c[0xf]) ^ 0x1f;
      uVar6 = 0x70 - uVar14;
      uVar15 = uVar6 & 0x1f ^ 0x1f;
      iVar9 = -(uVar6 >> 3 & 0xc);
      uVar16 = *(uint *)((int)local_cc + iVar9 + 4);
      uVar10 = uVar16 << (uVar6 & 0x1f) | (*(uint *)((int)local_cc + iVar9) >> 1) >> uVar15;
      uVar8 = 0;
      uVar2 = uVar14 * 0x10000 +
              ((*(int *)((int)local_cc + iVar9 + 8) << (uVar6 & 0x1f) | (uVar16 >> 1) >> uVar15) ^
              0x10000) + 0x3fff0000 | uVar2 & 0x80000000;
    }
    break;
  case 2:
    uVar2 = *(uint *)(bits + 4);
    iVar9 = *(int *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
    if (iVar9 == 0 && uVar2 == 0) {
      uVar10 = 0;
      uVar2 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_cc[10] = 0;
      local_cc[9] = 0;
      local_cc[6] = 0;
      local_cc[5] = 0;
      local_cc[4] = 0;
      local_cc[3] = 0;
      local_cc[7] = iVar9;
      if ((int)uVar2 < 0) {
        local_cc[7] = -iVar9;
      }
      local_cc[8] = uVar2;
      if ((int)uVar2 < 0) {
        local_cc[8] = -(uVar2 + (iVar9 != 0));
      }
      uVar6 = LZCOUNT(local_cc[7]) + 0x20;
      if (local_cc[8] != 0) {
        uVar6 = LZCOUNT(local_cc[8]);
      }
      uVar15 = 0x70 - (uVar6 ^ 0x3f);
      uVar16 = uVar15 & 0x1f ^ 0x1f;
      iVar9 = -(uVar15 >> 3 & 0xc);
      uVar14 = *(uint *)((int)local_cc + iVar9 + 0x24);
      uVar8 = *(uint *)((int)local_cc + iVar9 + 0x20);
      uVar17 = *(uint *)((int)local_cc + iVar9 + 0x1c);
      uVar10 = uVar14 << (uVar15 & 0x1f) | (uVar8 >> 1) >> uVar16;
      uVar3 = uVar17 << (uVar15 & 0x1f);
      uVar8 = uVar8 << (uVar15 & 0x1f) | (uVar17 >> 1) >> uVar16;
      uVar2 = (uVar6 ^ 0x3f) * 0x10000 +
              ((*(int *)((int)local_cc + iVar9 + 0x28) << (uVar15 & 0x1f) | (uVar14 >> 1) >> uVar16)
              ^ 0x10000) + 0x3fff0000 | uVar2 & 0x80000000;
    }
    break;
  case 3:
    iVar12 = *(int *)(bits + 8);
    iVar9 = *(int *)bits;
    local_cc[0x10] = *(int *)(bits + 4);
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((iVar9 == 0 && iVar12 == 0) && local_cc[0x10] == 0) {
      uVar10 = 0;
      uVar2 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
      uVar6 = iVar12 >> 0x1f;
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_cc[0xe] = 0;
      local_cc[0xd] = 0;
      local_cc[0xc] = 0;
      local_cc[0xb] = 0;
      uVar2 = (uint)(local_cc[0x10] != 0);
      if (local_cc[0x10] == 0) {
        uVar2 = (uint)(iVar9 != 0);
      }
      bVar1 = (int)uVar6 < 0;
      local_cc[0xf] = iVar9;
      if (bVar1) {
        local_cc[0xf] = -iVar9;
      }
      local_cc[0x11] = iVar12;
      if (bVar1) {
        local_cc[0x10] = -(local_cc[0x10] + (iVar9 != 0));
        local_cc[0x11] = -iVar12 - uVar2;
      }
      local_cc[0x12] = uVar6;
      if (bVar1) {
        local_cc[0x12] = -(uVar6 + (iVar12 != 0) + (uint)((uint)-iVar12 < uVar2));
      }
      iVar9 = LZCOUNT(local_cc[0xf]) + 0x20;
      if (local_cc[0x10] != 0) {
        iVar9 = LZCOUNT(local_cc[0x10]);
      }
      uVar2 = LZCOUNT(local_cc[0x11]) + 0x20;
      if (local_cc[0x12] != 0) {
        uVar2 = LZCOUNT(local_cc[0x12]);
      }
      uVar14 = iVar9 + 0x40;
      if (local_cc[0x11] != 0 || local_cc[0x12] != 0) {
        uVar14 = uVar2;
      }
      uVar15 = 0x70 - (uVar14 ^ 0x7f);
      uVar16 = uVar15 & 0x1f ^ 0x1f;
      iVar9 = -(uVar15 >> 3 & 0xc);
      uVar2 = *(uint *)((int)local_cc + iVar9 + 0x44);
      uVar17 = *(uint *)((int)local_cc + iVar9 + 0x40);
      uVar8 = *(uint *)((int)local_cc + iVar9 + 0x3c);
      uVar10 = uVar2 << (uVar15 & 0x1f) | (uVar17 >> 1) >> uVar16;
      uVar3 = uVar8 << (uVar15 & 0x1f);
      uVar8 = uVar17 << (uVar15 & 0x1f) | (uVar8 >> 1) >> uVar16;
      uVar2 = (uVar14 ^ 0x7f) * 0x10000 +
              ((*(int *)((int)local_cc + iVar9 + 0x48) << (uVar15 & 0x1f) | (uVar2 >> 1) >> uVar16)
              ^ 0x10000) + 0x3fff0000 | uVar6 & 0x80000000;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
    uVar6 = *(uint *)(bits + 0xc);
    uVar2 = *(uint *)(bits + 4);
    uVar10 = *(uint *)(bits + 8);
    uVar3 = *(uint *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar3 == 0 && uVar10 == 0) && (uVar2 == 0 && uVar6 == 0)) {
      uVar10 = 0;
      uVar2 = 0;
      uVar3 = 0;
      uVar8 = 0;
    }
    else {
      uVar8 = (uint)(uVar2 != 0);
      if (uVar2 == 0) {
        uVar8 = (uint)(uVar3 != 0);
      }
      bVar1 = (int)uVar6 < 0;
      local_cc[0x1e] = uVar6;
      local_cc[0x1d] = uVar10;
      if (bVar1) {
        local_cc[0x1e] = -(uVar6 + (uVar10 != 0) + (uint)(-uVar10 < uVar8));
        local_cc[0x1d] = -uVar10 - uVar8;
      }
      local_cc[0x1c] = uVar2;
      if (bVar1) {
        local_cc[0x1c] = -(uVar2 + (uVar3 != 0));
      }
      local_cc[0x1b] = uVar3;
      if (bVar1) {
        local_cc[0x1b] = -uVar3;
      }
      uVar8 = LZCOUNT(local_cc[0x1d]) + 0x20;
      if (local_cc[0x1e] != 0) {
        uVar8 = LZCOUNT(local_cc[0x1e]);
      }
      iVar9 = LZCOUNT(local_cc[0x1b]) + 0x20;
      if (local_cc[0x1c] != 0) {
        iVar9 = LZCOUNT(local_cc[0x1c]);
      }
      uVar14 = iVar9 + 0x40;
      if (local_cc[0x1d] != 0 || local_cc[0x1e] != 0) {
        uVar14 = uVar8;
      }
      uVar15 = uVar14 ^ 0x7f;
      if (uVar15 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_cc[0x18] = local_cc[0x1c];
        local_cc[0x17] = local_cc[0x1b];
        local_cc[0x19] = local_cc[0x1d];
        local_cc[0x1a] = local_cc[0x1e];
        local_cc[0x16] = 0;
        local_cc[0x15] = 0;
        local_cc[0x14] = 0;
        local_cc[0x13] = 0;
        uVar2 = 0x70 - uVar15;
        uVar14 = uVar2 & 0x1f ^ 0x1f;
        iVar9 = -(uVar2 >> 3 & 0xc);
        uVar8 = *(uint *)((int)local_cc + iVar9 + 0x60);
        uVar16 = *(uint *)((int)local_cc + iVar9 + 100);
        uVar3 = *(uint *)((int)local_cc + iVar9 + 0x5c);
        uVar10 = uVar16 << (uVar2 & 0x1f) | (uVar8 >> 1) >> uVar14;
        uVar8 = uVar8 << (uVar2 & 0x1f) | (uVar3 >> 1) >> uVar14;
        uVar14 = (*(int *)((int)local_cc + iVar9 + 0x68) << (uVar2 & 0x1f) | (uVar16 >> 1) >> uVar14
                 ) ^ 0x10000;
        uVar3 = uVar3 << (uVar2 & 0x1f);
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        local_cc[0x22] = 0;
        local_cc[0x21] = 0;
        local_cc[0x20] = 0;
        local_cc[0x1f] = 0;
        uVar14 = 0xe - uVar14;
        uVar16 = uVar14 >> 3 & 0xc;
        uVar17 = uVar14 & 0x1f ^ 0x1f;
        uVar8 = 0x40 - LZCOUNT(~uVar2 & uVar2 - 1);
        if (uVar3 != 0) {
          uVar8 = 0x20 - LZCOUNT(~uVar3 & uVar3 - 1);
        }
        uVar4 = *(uint *)((int)local_cc + uVar16 + 0x70);
        uVar18 = *(uint *)((int)local_cc + uVar16 + 0x74);
        uVar5 = *(uint *)((int)local_cc + uVar16 + 0x78);
        iVar9 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
        if (uVar10 != 0) {
          iVar9 = 0x20 - LZCOUNT(~uVar10 & uVar10 - 1);
        }
        uVar16 = (*(uint *)((int)local_cc + uVar16 + 0x6c) >> (uVar14 & 0x1f) |
                 (uVar4 << 1) << uVar17) + 1;
        uVar4 = (uVar4 >> (uVar14 & 0x1f) | (uVar18 << 1) << uVar17) + (uint)(uVar16 == 0);
        uVar10 = iVar9 + 0x40;
        if (uVar3 != 0 || uVar2 != 0) {
          uVar10 = uVar8;
        }
        uVar2 = uVar18 >> (uVar14 & 0x1f) | (uVar5 << 1) << uVar17;
        uVar17 = uVar2 + (uVar16 == 0 && uVar4 == 0);
        uVar2 = (uVar5 >> (uVar14 & 0x1f) ^ 0x20000) + (uint)(uVar17 < uVar2);
        uVar8 = uVar4 >> 1 | uVar17 * -0x80000000;
        uVar3 = (uVar16 >> 1 | uVar4 * -0x80000000) & ~(uint)(uVar10 == (uVar14 & 0x7f));
        uVar14 = uVar2 >> 1;
        uVar10 = uVar17 >> 1 | uVar2 * -0x80000000;
      }
      uVar2 = uVar15 * 0x10000 + uVar14 + 0x3fff0000 | uVar6 & 0x80000000;
    }
    break;
  default:
                    /* Unresolved local var: usize clsb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    if (uVar6 == 0) {
      iVar9 = 0;
    }
    else {
      iVar12 = (uVar6 >> 2) - 1;
      iVar9 = 0;
      puVar11 = (uint *)(bits + iVar12 * 4);
      uVar2 = *puVar11;
      do {
                    /* Unresolved local var: u32 l@[???] */
        iVar9 = LZCOUNT(*puVar11 ^ (int)uVar2 >> 0x1f) + iVar9;
        if (*puVar11 != (int)uVar2 >> 0x1f) break;
        puVar11 = puVar11 + -1;
        bVar1 = iVar12 != 0;
        iVar12 = iVar12 + -1;
      } while (bVar1);
    }
    uVar2 = (uVar6 << 3 | 1) - iVar9;
    uVar10 = uVar2 - 0x74;
    if (uVar2 < uVar10) {
      uVar10 = 0;
    }
    uVar2 = uVar10 >> 5;
    if (uVar2 != 0) {
      iVar9 = uVar2 << 2;
      piVar13 = (int *)bits;
      do {
        if (*piVar13 != 0) {
          uVar2 = 1;
          goto LAB_0006d6cc;
        }
        iVar9 = iVar9 + -4;
        piVar13 = piVar13 + 1;
      } while (iVar9 != 0);
    }
    uVar2 = (uint)((*(uint *)(bits + uVar2 * 4) & ~(-1 << (uVar10 & 0x1f))) != 0);
LAB_0006d6cc:
    if (uVar6 == 0) {
      bits = 1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    puVar7 = (ushort *)(bits + (uVar10 >> 3));
                    /* Unresolved local var: u120 little_val@[???] */
    uVar8 = *(uint *)(puVar7 + 1) >> 0x10 | *(uint *)(puVar7 + 3) << 0x10;
    uVar3 = *(uint *)(puVar7 + 5) << 0x10 | *(uint *)(puVar7 + 3) >> 0x10;
    uVar14 = (uint)(byte)puVar7[7] << 0x10 | *(uint *)(puVar7 + 5) >> 0x10;
    uVar15 = uVar10 & 7;
    uVar16 = uVar14 >> uVar15;
    uVar6 = uVar8 >> uVar15 | (uVar3 << 1) << (~uVar15 & 0x1f);
    uVar3 = uVar3 >> uVar15 | (uVar14 << 1) << (uVar15 ^ 0x1f);
    if (4 < uVar15) {
                    /* Unresolved local var: u7 tail_bits@[???] */
      uVar16 = (uint)*(byte *)((int)puVar7 + 0xf) << (0x74 - (uVar10 & 3) & 0x1f) | uVar16;
    }
    uVar8 = ((uint)*puVar7 | *(uint *)(puVar7 + 1) << 0x10) >> uVar15 |
            (uVar8 << 1) << (uVar15 ^ 0x1f) | uVar2;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar8 == 0 && uVar3 == 0) && (uVar6 == 0 && (uVar16 & 0xfffff) == 0)) {
      local_38 = 0;
      local_34 = 0;
      local_cc[0x23] = 0;
      local_3c = 0;
    }
    else {
      uVar2 = (uint)(uVar6 != 0);
      if (uVar6 == 0) {
        uVar2 = (uint)(uVar8 != 0);
      }
      uVar15 = (int)(uVar16 << 0xc) >> 0xc;
      bVar1 = (int)uVar15 < 0;
      uVar14 = uVar3;
      if (bVar1) {
        uVar14 = -uVar3 - uVar2;
      }
      uVar16 = uVar8;
      if (bVar1) {
        uVar16 = -uVar8;
      }
      uVar5 = uVar6;
      uVar17 = uVar15;
      if (bVar1) {
        uVar5 = -(uVar6 + (uVar8 != 0));
        uVar17 = -(uVar15 + (uVar3 != 0) + (uint)(-uVar3 < uVar2));
      }
      iVar9 = LZCOUNT(uVar16) + 0x20;
      if (uVar5 != 0) {
        iVar9 = LZCOUNT(uVar5);
      }
      uVar2 = LZCOUNT(uVar14) + 0x20;
      if (uVar17 != 0) {
        uVar2 = LZCOUNT(uVar17);
      }
      uVar4 = iVar9 + 0x40;
      if (uVar14 != 0 || uVar17 != 0) {
        uVar4 = uVar2;
      }
      uVar2 = uVar4 ^ 0x7f;
      if (uVar2 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_10c[0] = uVar5;
        local_10c[1] = uVar14;
        local_10c[2] = uVar17;
        uVar3 = 0x70 - uVar2;
        uVar6 = uVar3 & 0x1f ^ 0x1f;
        iVar9 = -(uVar3 >> 3 & 0xc);
        local_cc[0x23] = *(uint *)((int)auStackY_310 + iVar9 + 0x200);
        uVar8 = *(uint *)((int)local_10c + iVar9 + 4);
        local_3c = *(uint *)((int)local_10c + iVar9) << (uVar3 & 0x1f) |
                   (local_cc[0x23] >> 1) >> uVar6;
        local_38 = uVar8 << (uVar3 & 0x1f) | (*(uint *)((int)local_10c + iVar9) >> 1) >> uVar6;
        uVar8 = (*(int *)((int)local_10c + iVar9 + 8) << (uVar3 & 0x1f) | (uVar8 >> 1) >> uVar6) ^
                0x10000;
        local_cc[0x23] = local_cc[0x23] << (uVar3 & 0x1f);
        in_stack_fffffef0 = uVar16;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        local_10c[5] = uVar14;
        local_10c[3] = uVar16;
        local_10c[6] = uVar17;
        local_10c[4] = uVar5;
        local_10c[10] = 0;
        local_10c[9] = 0;
        local_10c[8] = 0;
        local_10c[7] = 0;
        uVar4 = 0xe - uVar4;
        uVar17 = uVar4 >> 3 & 0xc;
        uVar16 = uVar4 & 0x1f ^ 0x1f;
        uVar14 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
        if (uVar8 != 0) {
          uVar14 = 0x20 - LZCOUNT(~uVar8 & uVar8 - 1);
        }
        uVar19 = *(uint *)((int)local_10c + uVar17 + 0x10);
        uVar18 = *(uint *)((int)local_10c + uVar17 + 0x18);
        uVar20 = *(uint *)((int)local_10c + uVar17 + 0x14);
        uVar5 = uVar20 >> (uVar4 & 0x1f) | (uVar18 << 1) << uVar16;
        uVar17 = (*(uint *)((int)local_10c + uVar17 + 0xc) >> (uVar4 & 0x1f) |
                 (uVar19 << 1) << uVar16) + 1;
        uVar16 = (uVar19 >> (uVar4 & 0x1f) | (uVar20 << 1) << uVar16) + (uint)(uVar17 == 0);
        uVar19 = uVar5 + (uVar17 == 0 && uVar16 == 0);
        iVar9 = 0x40 - LZCOUNT(~uVar15 & uVar15 - 1);
        if (uVar3 != 0) {
          iVar9 = 0x20 - LZCOUNT(~uVar3 & uVar3 - 1);
        }
        uVar5 = (uVar18 >> (uVar4 & 0x1f) ^ 0x20000) + (uint)(uVar19 < uVar5);
        uVar3 = iVar9 + 0x40;
        if (uVar8 != 0 || uVar6 != 0) {
          uVar3 = uVar14;
        }
        local_3c = uVar16 >> 1 | uVar19 * -0x80000000;
        uVar8 = uVar5 >> 1;
        local_38 = uVar19 >> 1 | uVar5 * -0x80000000;
        local_cc[0x23] = (uVar17 >> 1 | uVar16 * -0x80000000) & ~(uint)(uVar3 == (uVar4 & 0x7f));
      }
      local_34 = uVar2 * 0x10000 + uVar8 + 0x3fff0000 | uVar15 & 0x80000000;
    }
    x._0_4_ = &local_30;
    x._4_4_ = local_cc + 0x23;
    x._12_4_ = uVar2;
    x._8_4_ = uVar10;
    ldexp__func_39((f128)x,in_stack_fffffef0);
    uVar2 = local_24;
    uVar10 = local_28;
    uVar3 = local_30;
    uVar8 = local_2c;
  }
  *(uint *)(a + 0xc) = uVar2;
  *(uint *)(a + 8) = uVar10;
  *(uint *)(a + 4) = uVar8;
  *(uint *)a = uVar3;
  return;
}

