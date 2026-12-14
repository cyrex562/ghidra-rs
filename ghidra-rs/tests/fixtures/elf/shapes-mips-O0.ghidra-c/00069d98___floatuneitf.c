
void __floatuneitf(u8 *a,usize bits)

{
  int *piVar1;
  uint uVar2;
  uint uVar3;
  ushort *puVar4;
  uint in_a2;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  undefined1 x [16];
  uint auStackY_310 [128];
  uint in_stack_fffffef0;
  uint local_10c [16];
  uint local_cc [36];
  uint local_3c;
  uint local_38;
  int local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  int local_24;
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (in_a2 == 0) {
    uVar5 = 1;
  }
  else {
    uVar7 = 1 << (0x20U - LZCOUNT(((in_a2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar5 = 8;
    if (uVar7 < 8) {
      uVar5 = uVar7;
    }
  }
  uVar3 = (((in_a2 & 0xfff8) >> 3) + (uint)((in_a2 & 7) != 0) + uVar5) - 1 & -uVar5 & 0xffff;
  uVar5 = uVar3 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  iVar6 = 0;
  uVar7 = 0;
  uVar11 = 0;
  uVar2 = 0;
  switch(uVar5) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    local_10c[0xf] = *(uint *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (local_10c[0xf] == 0) {
      uVar7 = 0;
      iVar6 = 0;
      uVar11 = 0;
      uVar2 = 0;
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
      uVar5 = 0x70 - (LZCOUNT(local_10c[0xf]) ^ 0x1fU);
      uVar8 = uVar5 & 0x1f ^ 0x1f;
      iVar6 = -(uVar5 >> 3 & 0xc);
      uVar11 = 0;
      uVar3 = *(uint *)((int)local_cc + iVar6 + 4);
      uVar7 = uVar3 << (uVar5 & 0x1f) | (*(uint *)((int)local_cc + iVar6) >> 1) >> uVar8;
      uVar2 = 0;
      iVar6 = (LZCOUNT(local_10c[0xf]) ^ 0x1fU) * 0x10000 +
              ((*(int *)((int)local_cc + iVar6 + 8) << (uVar5 & 0x1f) | (uVar3 >> 1) >> uVar8) ^
              0x10000) + 0x3fff0000;
    }
    break;
  case 2:
    local_cc[8] = *(int *)(bits + 4);
    local_cc[7] = *(uint *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (local_cc[7] == 0 && local_cc[8] == 0) {
      uVar7 = 0;
      iVar6 = 0;
      uVar11 = 0;
      uVar2 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_cc[10] = 0;
      local_cc[9] = 0;
      local_cc[6] = 0;
      local_cc[5] = 0;
      local_cc[4] = 0;
      local_cc[3] = 0;
      uVar5 = LZCOUNT(local_cc[7]) + 0x20;
      if (local_cc[8] != 0) {
        uVar5 = LZCOUNT(local_cc[8]);
      }
      uVar8 = 0x70 - (uVar5 ^ 0x3f);
      uVar9 = uVar8 & 0x1f ^ 0x1f;
      iVar6 = -(uVar8 >> 3 & 0xc);
      uVar2 = *(uint *)((int)local_cc + iVar6 + 0x20);
      uVar3 = *(uint *)((int)local_cc + iVar6 + 0x24);
      uVar7 = uVar3 << (uVar8 & 0x1f) | (uVar2 >> 1) >> uVar9;
      uVar11 = *(uint *)((int)local_cc + iVar6 + 0x1c);
      uVar2 = uVar2 << (uVar8 & 0x1f) | (uVar11 >> 1) >> uVar9;
      iVar6 = (uVar5 ^ 0x3f) * 0x10000 +
              ((*(int *)((int)local_cc + iVar6 + 0x28) << (uVar8 & 0x1f) | (uVar3 >> 1) >> uVar9) ^
              0x10000) + 0x3fff0000;
      uVar11 = uVar11 << (uVar8 & 0x1f);
    }
    break;
  case 3:
    local_cc[0x11] = *(int *)(bits + 8);
    local_cc[0xf] = *(uint *)bits;
    local_cc[0x10] = *(int *)(bits + 4);
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_cc[0xf] == 0 && local_cc[0x11] == 0) && local_cc[0x10] == 0) {
      uVar7 = 0;
      iVar6 = 0;
      uVar11 = 0;
      uVar2 = 0;
    }
    else {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_cc[0x12] = 0;
      local_cc[0xe] = 0;
      local_cc[0xd] = 0;
      local_cc[0xc] = 0;
      local_cc[0xb] = 0;
      iVar6 = LZCOUNT(local_cc[0xf]) + 0x20;
      if (local_cc[0x10] != 0) {
        iVar6 = LZCOUNT(local_cc[0x10]);
      }
      uVar5 = iVar6 + 0x40;
      if (local_cc[0x11] != 0) {
        uVar5 = LZCOUNT(local_cc[0x11]) + 0x20;
      }
      uVar8 = 0x70 - (uVar5 ^ 0x7f);
      uVar3 = uVar8 & 0x1f ^ 0x1f;
      iVar6 = -(uVar8 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_cc + iVar6 + 0x44);
      uVar11 = *(uint *)((int)local_cc + iVar6 + 0x3c);
      uVar2 = *(uint *)((int)local_cc + iVar6 + 0x40);
      uVar7 = uVar9 << (uVar8 & 0x1f) | (uVar2 >> 1) >> uVar3;
      uVar2 = uVar2 << (uVar8 & 0x1f) | (uVar11 >> 1) >> uVar3;
      uVar11 = uVar11 << (uVar8 & 0x1f);
      iVar6 = (uVar5 ^ 0x7f) * 0x10000 +
              ((*(int *)((int)local_cc + iVar6 + 0x48) << (uVar8 & 0x1f) | (uVar9 >> 1) >> uVar3) ^
              0x10000) + 0x3fff0000;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    local_cc[0x1e] = *(uint *)(bits + 0xc);
    local_cc[0x1c] = *(uint *)(bits + 4);
    local_cc[0x1d] = *(uint *)(bits + 8);
    local_cc[0x1b] = *(uint *)bits;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_cc[0x1b] == 0 && local_cc[0x1d] == 0) && (local_cc[0x1c] == 0 && local_cc[0x1e] == 0)
       ) {
      uVar7 = 0;
      iVar6 = 0;
      uVar11 = 0;
      uVar2 = 0;
    }
    else {
      uVar5 = LZCOUNT(local_cc[0x1d]) + 0x20;
      if (local_cc[0x1e] != 0) {
        uVar5 = LZCOUNT(local_cc[0x1e]);
      }
      iVar6 = LZCOUNT(local_cc[0x1b]) + 0x20;
      if (local_cc[0x1c] != 0) {
        iVar6 = LZCOUNT(local_cc[0x1c]);
      }
      uVar7 = iVar6 + 0x40;
      if (local_cc[0x1d] != 0 || local_cc[0x1e] != 0) {
        uVar7 = uVar5;
      }
      uVar5 = uVar7 ^ 0x7f;
      if (uVar5 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_cc[0x19] = local_cc[0x1d];
        local_cc[0x18] = local_cc[0x1c];
        local_cc[0x17] = local_cc[0x1b];
        local_cc[0x1a] = local_cc[0x1e];
        local_cc[0x16] = 0;
        local_cc[0x15] = 0;
        local_cc[0x14] = 0;
        local_cc[0x13] = 0;
        uVar3 = 0x70 - uVar5;
        uVar8 = uVar3 & 0x1f ^ 0x1f;
        iVar6 = -(uVar3 >> 3 & 0xc);
        uVar9 = *(uint *)((int)local_cc + iVar6 + 0x60);
        uVar10 = *(uint *)((int)local_cc + iVar6 + 100);
        uVar2 = *(uint *)((int)local_cc + iVar6 + 0x5c);
        uVar11 = uVar2 << (uVar3 & 0x1f);
        uVar7 = uVar10 << (uVar3 & 0x1f) | (uVar9 >> 1) >> uVar8;
        uVar2 = uVar9 << (uVar3 & 0x1f) | (uVar2 >> 1) >> uVar8;
        uVar3 = (*(int *)((int)local_cc + iVar6 + 0x68) << (uVar3 & 0x1f) | (uVar10 >> 1) >> uVar8)
                ^ 0x10000;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        local_cc[0x22] = 0;
        local_cc[0x21] = 0;
        local_cc[0x20] = 0;
        local_cc[0x1f] = 0;
        uVar7 = 0xe - uVar7;
        uVar2 = uVar7 >> 3 & 0xc;
        uVar3 = uVar7 & 0x1f ^ 0x1f;
        uVar11 = 0x40 - LZCOUNT(~local_cc[0x1c] & local_cc[0x1c] - 1);
        if (local_cc[0x1b] != 0) {
          uVar11 = 0x20 - LZCOUNT(~local_cc[0x1b] & local_cc[0x1b] - 1);
        }
        uVar8 = *(uint *)((int)local_cc + uVar2 + 0x70);
        uVar10 = *(uint *)((int)local_cc + uVar2 + 0x74);
        uVar9 = *(uint *)((int)local_cc + uVar2 + 0x78);
        iVar6 = 0x40 - LZCOUNT(~local_cc[0x1e] & local_cc[0x1e] - 1);
        if (local_cc[0x1d] != 0) {
          iVar6 = 0x20 - LZCOUNT(~local_cc[0x1d] & local_cc[0x1d] - 1);
        }
        uVar12 = (*(uint *)((int)local_cc + uVar2 + 0x6c) >> (uVar7 & 0x1f) | (uVar8 << 1) << uVar3)
                 + 1;
        uVar2 = iVar6 + 0x40;
        if (local_cc[0x1b] != 0 || local_cc[0x1c] != 0) {
          uVar2 = uVar11;
        }
        uVar13 = (uVar8 >> (uVar7 & 0x1f) | (uVar10 << 1) << uVar3) + (uint)(uVar12 == 0);
        uVar3 = uVar10 >> (uVar7 & 0x1f) | (uVar9 << 1) << uVar3;
        uVar8 = uVar3 + (uVar12 == 0 && uVar13 == 0);
        uVar11 = (uVar12 >> 1 | uVar13 * -0x80000000) & ~(uint)(uVar2 == (uVar7 & 0x7f));
        uVar7 = (uVar9 >> (uVar7 & 0x1f) ^ 0x20000) + (uint)(uVar8 < uVar3);
        uVar2 = uVar13 >> 1 | uVar8 * -0x80000000;
        uVar3 = uVar7 >> 1;
        uVar7 = uVar8 >> 1 | uVar7 * -0x80000000;
      }
      iVar6 = uVar5 * 0x10000 + uVar3 + 0x3fff0000;
    }
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    if (uVar3 == 0) {
      iVar6 = 0;
    }
    else {
      piVar1 = (int *)(uVar3 + bits);
      iVar6 = 0;
      do {
        uVar5 = uVar5 - 1;
        piVar1 = piVar1 + -1;
                    /* Unresolved local var: u32 l@[???] */
        iVar6 = LZCOUNT(*piVar1) + iVar6;
        if (*piVar1 != 0) break;
      } while (uVar5 != 0);
    }
    uVar5 = uVar3 * 8 - iVar6;
    uVar7 = uVar5 - 0x73;
    if (uVar5 < uVar7) {
      uVar7 = 0;
    }
    uVar5 = uVar7 >> 5;
    if (uVar5 != 0) {
      iVar6 = uVar5 << 2;
      piVar1 = (int *)bits;
      do {
        if (*piVar1 != 0) {
          uVar5 = 1;
          goto LAB_0006a2c0;
        }
        iVar6 = iVar6 + -4;
        piVar1 = piVar1 + 1;
      } while (iVar6 != 0);
    }
    uVar5 = (uint)((*(uint *)(bits + uVar5 * 4) & ~(-1 << (uVar7 & 0x1f))) != 0);
LAB_0006a2c0:
    if (uVar3 == 0) {
      bits = 1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    puVar4 = (ushort *)(bits + (uVar7 >> 3));
                    /* Unresolved local var: u120 little_val@[???] */
    uVar3 = *(uint *)(puVar4 + 1) >> 0x10 | *(uint *)(puVar4 + 3) << 0x10;
    uVar2 = *(uint *)(puVar4 + 5) << 0x10 | *(uint *)(puVar4 + 3) >> 0x10;
    uVar9 = (uint)(byte)puVar4[7] << 0x10 | *(uint *)(puVar4 + 5) >> 0x10;
    uVar10 = uVar7 & 7;
    uVar11 = uVar9 >> uVar10;
    uVar8 = uVar3 >> uVar10 | (uVar2 << 1) << (~uVar10 & 0x1f);
    uVar2 = uVar2 >> uVar10 | (uVar9 << 1) << (uVar10 ^ 0x1f);
    if (5 < uVar10) {
                    /* Unresolved local var: u7 tail_bits@[???] */
      uVar11 = (uint)*(byte *)((int)puVar4 + 0xf) << (0x73 - (uVar7 + 3 & 7) & 0x1f) | uVar11;
    }
    uVar5 = ((uint)*puVar4 | *(uint *)(puVar4 + 1) << 0x10) >> uVar10 |
            (uVar3 << 1) << (uVar10 ^ 0x1f) | uVar5;
    uVar11 = uVar11 & 0x7ffff;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar5 == 0 && uVar2 == 0) && (uVar8 == 0 && uVar11 == 0)) {
      local_38 = 0;
      local_34 = 0;
      local_cc[0x23] = 0;
      local_3c = 0;
    }
    else {
      uVar3 = LZCOUNT(uVar2) + 0x20;
      if (uVar11 != 0) {
        uVar3 = LZCOUNT(uVar11);
      }
      iVar6 = LZCOUNT(uVar5) + 0x20;
      if (uVar8 != 0) {
        iVar6 = LZCOUNT(uVar8);
      }
      uVar9 = iVar6 + 0x40;
      if (uVar2 != 0 || uVar11 != 0) {
        uVar9 = uVar3;
      }
      uVar3 = uVar9 ^ 0x7f;
      if (uVar3 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_10c[1] = uVar2;
        local_10c[0] = uVar8;
        local_10c[2] = uVar11;
        uVar2 = 0x70 - uVar3;
        uVar8 = uVar2 & 0x1f ^ 0x1f;
        iVar6 = -(uVar2 >> 3 & 0xc);
        local_cc[0x23] = *(uint *)((int)auStackY_310 + iVar6 + 0x200);
        uVar11 = *(uint *)((int)local_10c + iVar6 + 4);
        local_3c = *(uint *)((int)local_10c + iVar6) << (uVar2 & 0x1f) |
                   (local_cc[0x23] >> 1) >> uVar8;
        local_38 = uVar11 << (uVar2 & 0x1f) | (*(uint *)((int)local_10c + iVar6) >> 1) >> uVar8;
        uVar11 = (*(int *)((int)local_10c + iVar6 + 8) << (uVar2 & 0x1f) | (uVar11 >> 1) >> uVar8) ^
                 0x10000;
        local_cc[0x23] = local_cc[0x23] << (uVar2 & 0x1f);
        in_stack_fffffef0 = uVar5;
      }
      else {
                    /* Unresolved local var: bool exact_tie@[???] */
        local_10c[3] = uVar5;
        local_10c[4] = uVar8;
        local_10c[5] = uVar2;
        local_10c[6] = uVar11;
        local_10c[10] = 0;
        local_10c[9] = 0;
        local_10c[8] = 0;
        local_10c[7] = 0;
        uVar9 = 0xe - uVar9;
        uVar12 = uVar9 >> 3 & 0xc;
        uVar14 = uVar9 & 0x1f ^ 0x1f;
        uVar13 = *(uint *)((int)local_10c + uVar12 + 0x10);
        uVar15 = *(uint *)((int)local_10c + uVar12 + 0x14);
        uVar16 = *(uint *)((int)local_10c + uVar12 + 0x18);
        uVar10 = 0x40 - LZCOUNT(~uVar8 & uVar8 - 1);
        if (uVar5 != 0) {
          uVar10 = 0x20 - LZCOUNT(~uVar5 & uVar5 - 1);
        }
        iVar6 = 0x40 - LZCOUNT(~uVar11 & uVar11 - 1);
        if (uVar2 != 0) {
          iVar6 = 0x20 - LZCOUNT(~uVar2 & uVar2 - 1);
        }
        uVar2 = (*(uint *)((int)local_10c + uVar12 + 0xc) >> (uVar9 & 0x1f) |
                (uVar13 << 1) << uVar14) + 1;
        uVar11 = iVar6 + 0x40;
        if (uVar5 != 0 || uVar8 != 0) {
          uVar11 = uVar10;
        }
        uVar10 = (uVar13 >> (uVar9 & 0x1f) | (uVar15 << 1) << uVar14) + (uint)(uVar2 == 0);
        uVar5 = uVar15 >> (uVar9 & 0x1f) | (uVar16 << 1) << uVar14;
        uVar8 = uVar5 + (uVar2 == 0 && uVar10 == 0);
        local_cc[0x23] = (uVar2 >> 1 | uVar10 * -0x80000000) & ~(uint)(uVar11 == (uVar9 & 0x7f));
        uVar5 = (uVar16 >> (uVar9 & 0x1f) ^ 0x20000) + (uint)(uVar8 < uVar5);
        local_3c = uVar10 >> 1 | uVar8 * -0x80000000;
        uVar11 = uVar5 >> 1;
        local_38 = uVar8 >> 1 | uVar5 * -0x80000000;
      }
      local_34 = uVar3 * 0x10000 + uVar11 + 0x3fff0000;
    }
    x._0_4_ = &local_30;
    x._4_4_ = local_cc + 0x23;
    x._12_4_ = local_38;
    x._8_4_ = uVar7;
    ldexp__func_39((f128)x,in_stack_fffffef0);
    iVar6 = local_24;
    uVar7 = local_28;
    uVar11 = local_30;
    uVar2 = local_2c;
  }
  *(int *)(a + 0xc) = iVar6;
  *(uint *)(a + 8) = uVar7;
  *(uint *)(a + 4) = uVar2;
  *(uint *)a = uVar11;
  return;
}

