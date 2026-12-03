
void __fixunstfei(u8 *r,usize bits,compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  u8 *puVar1;
  byte *pbVar2;
  uint uVar3;
  int iVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  byte bVar14;
  uint uVar15;
  bool bVar16;
  uint local_128 [4];
  undefined4 local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  undefined4 local_100;
  undefined4 local_fc;
  uint local_f8 [7];
  uint uStack_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined4 uStack_c0;
  uint uStack_bc;
  undefined4 local_b8;
  undefined4 local_b4;
  undefined4 local_b0;
  undefined4 local_ac;
  undefined4 uStack_a0;
  uint uStack_9c;
  undefined4 local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  undefined4 local_80;
  undefined4 local_7c;
  uint local_78 [6];
  undefined4 uStack_60;
  uint uStack_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  uint local_38 [5];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar10 = 1;
  }
  else {
    uVar10 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar10) {
      uVar10 = 8;
    }
  }
  uVar6 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar6 = uVar6 + 1;
  }
  uVar15 = a.hi._4_4_;
  local_f8[2] = (uint)a.hi;
  uVar6 = (uVar6 + uVar10) - 1 & -uVar10;
  uVar10 = uVar6 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f128) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u113 int@[???] */
  switch(uVar10 >> 2) {
  case 0:
    goto switchD_00056e7c_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 result@[???] */
    uVar6 = (uVar15 & 0x7fffffff) >> 0x10;
    uVar10 = 0;
    if (((-1 < (int)uVar15) && (0x3ffe < uVar6)) &&
       (uVar10 = 0xffffffff, 0xffffffdf < uVar6 - 0x401f)) {
      uVar10 = 0x6f - (uVar15 >> 0x10);
      local_f8[6] = local_f8[2];
      uStack_dc = uVar15 & 0xffff | 0x10000;
      local_cc = 0;
      local_d0 = 0;
      local_d4 = 0;
      local_d8 = 0;
      uVar6 = (uVar10 & 0x7f) >> 5;
      uVar10 = uVar10 & 0x1f;
      uVar10 = local_128[uVar6 + 0x10] >> uVar10 | (local_128[uVar6 + 0x11] << 1) << (uVar10 ^ 0x1f)
      ;
    }
    *(uint *)r = uVar10;
    return;
  case 2:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u64 result@[???] */
    uVar10 = (uVar15 & 0x7fffffff) >> 0x10;
    uVar6 = 0;
    if ((int)uVar15 < 0) {
      r[0] = 0;
      r[1] = 0;
      r[2] = 0;
      r[3] = 0;
      r[4] = 0;
      r[5] = 0;
      r[6] = 0;
      r[7] = 0;
      return;
    }
    uVar9 = 0;
    if (0x3ffe < uVar10) {
      uVar6 = 0xffffffff;
      uVar9 = 0xffffffff;
      if (0xffffffbf < uVar10 - 0x403f) {
        uVar10 = 0x6f - (uVar15 >> 0x10);
        uStack_c0 = local_f8[2];
        uStack_bc = uVar15 & 0xffff | 0x10000;
        local_ac = 0;
        local_b0 = 0;
        local_b4 = 0;
        local_b8 = 0;
        uVar6 = (uVar10 & 0x7f) >> 5;
        uVar10 = uVar10 & 0x1f;
        uVar9 = local_128[uVar6 + 0x19] >> uVar10 |
                (local_128[uVar6 + 0x1a] << 1) << (uVar10 ^ 0x1f);
        uVar6 = local_128[uVar6 + 0x18] >> uVar10 |
                (local_128[uVar6 + 0x19] << 1) << (uVar10 ^ 0x1f);
      }
    }
    *(uint *)r = uVar6;
    *(uint *)(r + 4) = uVar9;
    return;
  case 3:
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 result@[???] */
    uVar6 = (uVar15 & 0x7fffffff) >> 0x10;
    uVar10 = 0;
    if ((int)uVar15 < 0) {
      r[0] = 0;
      r[1] = 0;
      r[2] = 0;
      r[3] = 0;
      r[4] = 0;
      r[5] = 0;
      r[6] = 0;
      r[7] = 0;
      r[8] = 0;
      r[9] = 0;
      r[10] = 0;
      r[0xb] = 0;
      return;
    }
    uVar9 = 0;
    uVar12 = 0;
    if (0x3ffe < uVar6) {
      uVar10 = 0xffffffff;
      uVar9 = 0xffffffff;
      uVar12 = 0xffffffff;
      if (0xffffff7f < uVar6 - 0x407f) {
        if (0x406e < uVar6) {
          uVar10 = (uVar15 >> 0x10) + 0x11;
          local_7c = 0;
          local_80 = 0;
          local_84 = 0;
          local_88 = 0;
          local_78[2] = local_f8[2];
          local_78[3] = uVar15 & 0xffff;
          uVar6 = uVar10 & 0x1f;
          iVar4 = -(uVar10 >> 3 & 0xc);
          uVar10 = *(uint *)((int)local_128 + iVar4 + 0xb0);
          uVar15 = *(uint *)((int)local_128 + iVar4 + 0xb4);
          iVar4 = *(int *)((int)local_128 + iVar4 + 0xb8);
          *(uint *)r = uVar10 << uVar6;
          *(uint *)(r + 4) = uVar15 << uVar6 | (uVar10 >> 1) >> (uVar6 ^ 0x1f);
          *(uint *)(r + 8) = iVar4 << uVar6 | (uVar15 >> 1) >> (uVar6 ^ 0x1f);
          return;
        }
        uVar10 = 0x6f - (uVar15 >> 0x10);
        uStack_a0 = local_f8[2];
        uStack_9c = uVar15 & 0xffff | 0x10000;
        local_8c = 0;
        local_90 = 0;
        local_94 = 0;
        local_98 = 0;
        uVar6 = (uVar10 & 0x7f) >> 5;
        uVar10 = uVar10 & 0x1f;
        uVar15 = uVar10 ^ 0x1f;
        uVar12 = local_128[uVar6 + 0x22] >> uVar10 | (local_128[uVar6 + 0x23] << 1) << uVar15;
        uVar9 = local_128[uVar6 + 0x21] >> uVar10 | (local_128[uVar6 + 0x22] << 1) << uVar15;
        uVar10 = local_128[uVar6 + 0x20] >> uVar10 | (local_128[uVar6 + 0x21] << 1) << uVar15;
      }
    }
    *(uint *)r = uVar10;
    *(uint *)(r + 4) = uVar9;
    *(uint *)(r + 8) = uVar12;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u128 result@[???] */
    uVar6 = (uVar15 & 0x7fffffff) >> 0x10;
    uVar10 = 0;
    if ((int)uVar15 < 0) {
      r[0] = 0;
      r[1] = 0;
      r[2] = 0;
      r[3] = 0;
      r[4] = 0;
      r[5] = 0;
      r[6] = 0;
      r[7] = 0;
      r[8] = 0;
      r[9] = 0;
      r[10] = 0;
      r[0xb] = 0;
      r[0xc] = 0;
      r[0xd] = 0;
      r[0xe] = 0;
      r[0xf] = 0;
      return;
    }
    uVar12 = 0;
    uVar11 = 0;
    uVar9 = 0;
    if (0x3ffe < uVar6) {
      uVar10 = 0xffffffff;
      uVar12 = 0xffffffff;
      uVar11 = 0xffffffff;
      uVar9 = 0xffffffff;
      if (0xffffff7f < uVar6 - 0x407f) {
        local_38[3] = uVar15 & 0xffff | 0x10000;
        if (0x406e < uVar6) {
          local_3c = 0;
          uVar10 = (uVar15 >> 0x10) + 0x11;
          local_40 = 0;
          local_44 = 0;
          local_48 = 0;
          local_38[2] = local_f8[2];
          uVar6 = uVar10 & 0x1f;
          iVar4 = -(uVar10 >> 3 & 0xc);
          uVar10 = *(uint *)((int)local_128 + iVar4 + 0xf0);
          uVar12 = uVar6 ^ 0x1f;
          uVar9 = *(uint *)((int)local_128 + iVar4 + 0xf4);
          uVar15 = *(uint *)((int)local_128 + iVar4 + 0xf8);
          iVar4 = *(int *)((int)local_128 + iVar4 + 0xfc);
          *(uint *)r = uVar10 << uVar6;
          *(uint *)(r + 4) = uVar9 << uVar6 | (uVar10 >> 1) >> uVar12;
          *(uint *)(r + 8) = uVar15 << uVar6 | (uVar9 >> 1) >> uVar12;
          *(uint *)(r + 0xc) = iVar4 << uVar6 | (uVar15 >> 1) >> uVar12;
          return;
        }
        uVar10 = 0x6f - (uVar15 >> 0x10);
        local_4c = 0;
        uStack_60 = local_f8[2];
        uStack_5c = local_38[3];
        local_50 = 0;
        local_54 = 0;
        local_58 = 0;
        uVar6 = (uVar10 & 0x7f) >> 5;
        uVar10 = uVar10 & 0x1f;
        uVar15 = uVar10 ^ 0x1f;
        uVar9 = local_128[uVar6 + 0x33] >> uVar10;
        uVar11 = local_128[uVar6 + 0x32] >> uVar10 | (local_128[uVar6 + 0x33] << 1) << uVar15;
        uVar12 = local_128[uVar6 + 0x31] >> uVar10 | (local_128[uVar6 + 0x32] << 1) << uVar15;
        uVar10 = local_128[uVar6 + 0x30] >> uVar10 | (local_128[uVar6 + 0x31] << 1) << uVar15;
      }
    }
    *(uint *)r = uVar10;
    *(uint *)(r + 4) = uVar12;
    *(uint *)(r + 8) = uVar11;
    *(uint *)(r + 0xc) = uVar9;
    return;
  }
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u15 e@[???] */
  uVar9 = uVar15 >> 0x10;
  uVar12 = 0;
  if (((uVar15 & 0x7fffffff) >> 0x10) - 1 < 0x7ffe) {
    uVar7 = uVar9 & 0x7fff;
    if (uVar7 < 0x4070) {
      uVar11 = 0x406f;
    }
    else {
      uVar15 = uVar15 & 0x8000ffff | 0x406f0000;
      uVar11 = uVar7;
    }
    uVar11 = uVar11 + 0x7fffbf91 & 0x7fffffff;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u128 result@[???] */
    if (0x406f < uVar7) {
      uVar9 = uVar15 >> 0x10;
    }
    if (-1 < (int)uVar15) goto LAB_000571ac;
LAB_00057200:
    uVar8 = 0;
    uVar3 = 0;
    uVar7 = 0;
  }
  else {
    uVar11 = 0;
    if ((int)uVar15 < 0) goto LAB_00057200;
LAB_000571ac:
    uVar13 = uVar9 & 0x7fff;
    uVar8 = 0;
    uVar3 = 0;
    uVar7 = 0;
    if (0x3ffe < uVar13) {
      if (uVar13 - 0x407f < 0xffffff80) {
        uVar12 = 0xffffffff;
        uVar7 = 0x1ffff;
        uVar8 = 0xffffffff;
        uVar3 = 0xffffffff;
      }
      else {
        local_f8[3] = uVar15 & 0xffff | 0x10000;
        if (uVar13 < 0x406f) {
          local_10c = 0;
          local_110 = 0;
          local_114 = 0;
          local_118 = 0;
          local_128[2] = local_f8[2];
          local_128[3] = local_f8[3];
          uVar7 = (0x6f - uVar9 & 0x7f) >> 5;
          uVar9 = 0x6f - uVar9 & 0x1f;
          uVar12 = uVar9 ^ 0x1f;
          uVar3 = local_128[uVar7 + 2] >> uVar9 | (local_128[uVar7 + 3] << 1) << uVar12;
          uVar15 = local_128[uVar7 + 1] >> uVar9;
          uVar8 = uVar15 | (local_128[uVar7 + 2] << 1) << uVar12;
          uVar12 = local_128[uVar7] >> uVar9 | (local_128[uVar7 + 1] << 1) << uVar12;
          uVar7 = local_128[uVar7 + 3] >> uVar9;
        }
        else {
          local_fc = 0;
          local_100 = 0;
          local_104 = 0;
          local_108 = 0;
          iVar4 = -(uVar9 + 0x11 >> 3 & 0xc);
          uVar12 = *(uint *)((int)local_128 + iVar4 + 0x30);
          uVar15 = *(uint *)((int)local_128 + iVar4 + 0x34);
          uVar3 = *(uint *)((int)local_128 + iVar4 + 0x38);
          uVar9 = uVar9 + 0x11 & 0x1f;
          uVar13 = uVar9 ^ 0x1f;
          uVar8 = uVar15 << uVar9 | (uVar12 >> 1) >> uVar13;
          uVar7 = *(int *)((int)local_128 + iVar4 + 0x3c) << uVar9 | (uVar3 >> 1) >> uVar13;
          uVar3 = uVar3 << uVar9 | (uVar15 >> 1) >> uVar13;
          uVar12 = uVar12 << uVar9;
        }
      }
    }
  }
  bVar14 = (byte)uVar15;
  if ((uVar6 & 0xffff) == 0) {
    r = (u8 *)0x1;
  }
  else {
    uVar6 = 0;
    do {
      puVar1 = r + uVar6;
      puVar1[0] = 0;
      puVar1[1] = 0;
      puVar1[2] = 0;
      puVar1[3] = 0;
      uVar6 = uVar6 + 4;
    } while (uVar10 != uVar6);
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg8(r8): 0; DW_OP_stack_value]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
  uVar15 = uVar11 & 7;
  uVar6 = uVar3 << uVar15 | (uVar8 >> 1) >> (~uVar15 & 0x1f);
  pbVar2 = r + (uVar11 >> 3);
  uVar9 = uVar8 << uVar15 | (uVar12 >> 1) >> (uVar15 ^ 0x1f);
  uVar10 = (uVar7 & 0x1ffff) << uVar15;
  uVar11 = ~uVar11;
  bVar16 = (uVar11 & 7) != 0;
                    /* Unresolved local var: u8 tail@[???] */
  if (bVar16) {
    bVar14 = pbVar2[0xe];
    uVar11 = 0xfffffffe;
  }
  uVar7 = uVar10 | (uVar3 >> 1) >> (uVar15 ^ 0x1f);
  iVar4 = uVar12 << uVar15;
  bVar5 = (byte)(uVar10 >> 0x10);
  if (bVar16) {
    bVar5 = bVar14 & (byte)(uVar11 << uVar15) | bVar5;
  }
  pbVar2[3] = (byte)((uint)iVar4 >> 0x18);
  pbVar2[2] = (byte)((uint)iVar4 >> 0x10);
  pbVar2[1] = (byte)((uint)iVar4 >> 8);
  pbVar2[0xc] = (byte)uVar7;
  *pbVar2 = *pbVar2 & ~(byte)(-1 << uVar15) | (byte)iVar4;
  pbVar2[7] = (byte)(uVar9 >> 0x18);
  pbVar2[6] = (byte)(uVar9 >> 0x10);
  pbVar2[5] = (byte)(uVar9 >> 8);
  pbVar2[0xb] = (byte)(uVar6 >> 0x18);
  pbVar2[8] = (byte)uVar6;
  pbVar2[0xe] = bVar5;
  pbVar2[4] = (byte)uVar9;
  pbVar2[10] = (byte)(uVar6 >> 0x10);
  pbVar2[9] = (byte)(uVar6 >> 8);
  pbVar2[0xd] = (byte)(uVar7 >> 8);
switchD_00056e7c_caseD_0:
  return;
}

