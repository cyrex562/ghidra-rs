
u16 __floatuneihf(u8 *a,usize bits)

{
  u8 *puVar1;
  uint uVar2;
  ushort uVar3;
  u16 uVar4;
  u16 extraout_v0;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  f16 in_f12;
  uint local_48 [16];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar7 = 1;
  }
  else {
    uVar5 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar7 = 8;
    if (uVar5 < 8) {
      uVar7 = uVar5;
    }
  }
  uVar5 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar7) - 1 & -uVar7 & 0xffff;
  uVar7 = uVar5 >> 2;
  uVar4 = 0;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar7) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    uVar7 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar7 != 0) {
      uVar6 = LZCOUNT(uVar7);
      uVar5 = uVar6 ^ 0x1f;
      if (uVar5 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar3 = (ushort)(uVar7 << (10 - uVar5 & 0xf)) ^ 0x400;
      }
      else {
        if (0xf < uVar5) {
          return 0x7c00;
        }
        uVar3 = (ushort)(((uVar7 >> (0x14 - uVar6 & 0x1f) ^ 0x800) + 1 & 0xfffe) >> 1) &
                ~(ushort)(0x20U - LZCOUNT(~uVar7 & uVar7 - 1) == (0x14 - uVar6 & 0x1f));
      }
      uVar4 = uVar3 + (0x2e - (short)uVar6) * 0x400;
    }
    break;
  case 2:
    uVar5 = *(uint *)(a + 4);
    uVar7 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (uVar7 != 0 || uVar5 != 0) {
      uVar6 = LZCOUNT(uVar7) + 0x20;
      if (uVar5 != 0) {
        uVar6 = LZCOUNT(uVar5);
      }
      uVar9 = uVar6 ^ 0x3f;
      if (uVar9 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar3 = (ushort)(uVar7 << (10 - uVar9 & 0xf)) ^ 0x400;
      }
      else {
        if (0xf < uVar9) {
          return 0x7c00;
        }
        uVar9 = 0x40 - LZCOUNT(~uVar5 & uVar5 - 1);
        if (uVar7 != 0) {
          uVar9 = 0x20 - LZCOUNT(~uVar7 & uVar7 - 1);
        }
        uVar2 = 0x34 - uVar6;
        uVar7 = (uVar5 << 1) << ((uVar2 & 0x3f ^ 0x1f) & 0x1f) | uVar7 >> (uVar2 & 0x1f);
        if ((uVar2 & 0x20) != 0) {
          uVar7 = uVar5 >> (uVar2 & 0x1f);
        }
        uVar3 = (ushort)(((uVar7 ^ 0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar9 == (uVar2 & 0x3f));
      }
      uVar4 = uVar3 + (0x4e - (short)uVar6) * 0x400;
    }
    break;
  case 3:
    local_48[2] = *(uint *)(a + 8);
    local_48[0] = *(uint *)a;
    local_48[1] = *(uint *)(a + 4);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_48[0] != 0 || local_48[2] != 0) || local_48[1] != 0) {
      iVar8 = LZCOUNT(local_48[0]) + 0x20;
      if (local_48[1] != 0) {
        iVar8 = LZCOUNT(local_48[1]);
      }
      uVar7 = iVar8 + 0x40;
      if (local_48[2] != 0) {
        uVar7 = LZCOUNT(local_48[2]) + 0x20;
      }
      uVar5 = uVar7 ^ 0x7f;
      if (uVar5 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar3 = (ushort)(local_48[0] << (10 - uVar5 & 0xf)) ^ 0x400;
      }
      else {
        local_48[7] = 0;
        local_48[6] = 0;
        local_48[5] = 0;
        local_48[4] = 0;
        local_48[3] = 0;
        if (0xf < uVar5) {
          return 0x7c00;
        }
        uVar6 = 0x74 - uVar7;
        uVar9 = uVar6 >> 3 & 0xc;
        uVar5 = 0x40 - LZCOUNT(~local_48[1] & local_48[1] - 1);
        if (local_48[0] != 0) {
          uVar5 = 0x20 - LZCOUNT(~local_48[0] & local_48[0] - 1);
        }
        iVar8 = 0x40;
        if (local_48[2] != 0) {
          iVar8 = 0x20 - LZCOUNT(~local_48[2] & local_48[2] - 1);
        }
        uVar2 = iVar8 + 0x40;
        if (local_48[0] != 0 || local_48[1] != 0) {
          uVar2 = uVar5;
        }
        uVar3 = (ushort)((((*(uint *)((int)local_48 + uVar9) >> (uVar6 & 0x1f) |
                           (*(int *)((int)local_48 + uVar9 + 4) << 1) << (uVar6 & 0x1f ^ 0x1f)) ^
                          0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar2 == (uVar6 & 0x7f));
      }
      uVar4 = uVar3 + (-0x72 - (short)uVar7) * 0x400;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
    local_48[0xb] = *(uint *)(a + 0xc);
    local_48[9] = *(uint *)(a + 4);
    local_48[10] = *(uint *)(a + 8);
    local_48[8] = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((local_48[8] != 0 || local_48[10] != 0) || (local_48[9] != 0 || local_48[0xb] != 0)) {
      uVar7 = LZCOUNT(local_48[10]) + 0x20;
      if (local_48[0xb] != 0) {
        uVar7 = LZCOUNT(local_48[0xb]);
      }
      iVar8 = LZCOUNT(local_48[8]) + 0x20;
      if (local_48[9] != 0) {
        iVar8 = LZCOUNT(local_48[9]);
      }
      uVar5 = iVar8 + 0x40;
      if (local_48[10] != 0 || local_48[0xb] != 0) {
        uVar5 = uVar7;
      }
      uVar7 = uVar5 ^ 0x7f;
      if (uVar7 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar3 = (ushort)(local_48[8] << (10 - uVar7 & 0xf)) ^ 0x400;
      }
      else {
        local_48[0xf] = 0;
        local_48[0xe] = 0;
        local_48[0xd] = 0;
        local_48[0xc] = 0;
        if (0xf < uVar7) {
          return 0x7c00;
        }
        uVar6 = 0x74 - uVar5;
        uVar7 = 0x40 - LZCOUNT(~local_48[9] & local_48[9] - 1);
        if (local_48[8] != 0) {
          uVar7 = 0x20 - LZCOUNT(~local_48[8] & local_48[8] - 1);
        }
        uVar9 = uVar6 >> 3 & 0xc;
        iVar8 = 0x40 - LZCOUNT(~local_48[0xb] & local_48[0xb] - 1);
        if (local_48[10] != 0) {
          iVar8 = 0x20 - LZCOUNT(~local_48[10] & local_48[10] - 1);
        }
        uVar2 = iVar8 + 0x40;
        if (local_48[8] != 0 || local_48[9] != 0) {
          uVar2 = uVar7;
        }
        uVar3 = (ushort)((((*(uint *)((int)local_48 + uVar9 + 0x20) >> (uVar6 & 0x1f) |
                           (*(int *)((int)local_48 + uVar9 + 0x24) << 1) << (uVar6 & 0x1f ^ 0x1f)) ^
                          0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar2 == (uVar6 & 0x7f));
      }
      uVar4 = uVar3 + (-0x72 - (short)uVar5) * 0x400;
    }
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    if (uVar5 == 0) {
      iVar8 = 0;
    }
    else {
      puVar1 = a + uVar5;
      iVar8 = 0;
      do {
        uVar7 = uVar7 - 1;
        puVar1 = puVar1 + -4;
                    /* Unresolved local var: u32 l@[???] */
        iVar8 = LZCOUNT(*(int *)puVar1) + iVar8;
        if (*(int *)puVar1 != 0) break;
      } while (uVar7 != 0);
    }
    uVar7 = uVar5 * 8 - iVar8;
    uVar5 = uVar7 - 0xd;
    if (uVar7 < uVar5) {
      uVar5 = 0;
    }
    if (uVar5 >> 5 != 0) {
      iVar8 = (uVar5 >> 5) << 2;
      do {
        if (*(int *)a != 0) break;
        iVar8 = iVar8 + -4;
        a = a + 4;
      } while (iVar8 != 0);
    }
    ldexp__func_87(in_f12,uVar5);
    uVar4 = extraout_v0;
  }
  return uVar4;
}

