
u16 __floateihf(u8 *a,usize bits)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  ushort extraout_v0;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint *puVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  f16 in_f12;
  uint local_48 [16];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar6 = 1;
  }
  else {
    uVar2 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar6 = 8;
    if (uVar2 < 8) {
      uVar6 = uVar2;
    }
  }
  uVar6 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar6) - 1 & -uVar6 & 0xffff;
  uVar5 = 0;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar6 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    uVar6 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
    if (uVar6 != 0) {
      uVar5 = (ushort)((int)uVar6 >> 0x1f) & 0x8000;
      uVar7 = (uVar6 ^ (int)uVar6 >> 0x1f) - ((int)uVar6 >> 0x1f);
      uVar2 = LZCOUNT(uVar7);
      uVar8 = uVar2 ^ 0x1f;
      if (uVar8 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar4 = (ushort)(uVar7 << (10 - uVar8 & 0xf)) ^ 0x400;
      }
      else {
        if (0xf < uVar8) {
          return uVar5 | 0x7c00;
        }
        uVar4 = (ushort)(((uVar7 >> (0x14 - uVar2 & 0x1f) ^ 0x800) + 1 & 0xfffe) >> 1) &
                ~(ushort)(0x20U - LZCOUNT(~uVar6 & uVar6 - 1) == (0x14 - uVar2 & 0x1f));
      }
      uVar5 = uVar4 + (0x2e - (short)uVar2) * 0x400 | uVar5;
    }
    break;
  case 2:
    uVar2 = *(uint *)(a + 4);
    uVar6 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (uVar6 == 0 && uVar2 == 0) {
      uVar5 = 0;
    }
    else {
      uVar7 = uVar6;
      if ((int)uVar2 < 0) {
        uVar7 = -uVar6;
      }
      uVar8 = uVar2;
      if ((int)uVar2 < 0) {
        uVar8 = -(uVar2 + (uVar6 != 0));
      }
      uVar14 = LZCOUNT(uVar7) + 0x20;
      if (uVar8 != 0) {
        uVar14 = LZCOUNT(uVar8);
      }
      uVar11 = uVar14 ^ 0x3f;
      uVar5 = (ushort)((int)uVar2 >> 0x1f) & 0x8000;
      if (uVar11 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar4 = (ushort)(uVar7 << (10 - uVar11 & 0xf)) ^ 0x400;
      }
      else {
        if (0xf < uVar11) {
          return uVar5 | 0x7c00;
        }
        uVar2 = 0x40 - LZCOUNT(~uVar2 & uVar2 - 1);
        if (uVar6 != 0) {
          uVar2 = 0x20 - LZCOUNT(~uVar6 & uVar6 - 1);
        }
        uVar11 = 0x34 - uVar14;
        uVar6 = (uVar8 << 1) << ((uVar11 & 0x3f ^ 0x1f) & 0x1f) | uVar7 >> (uVar11 & 0x1f);
        if ((uVar11 & 0x20) != 0) {
          uVar6 = uVar8 >> (uVar11 & 0x1f);
        }
        uVar4 = (ushort)(((uVar6 ^ 0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar2 == (uVar11 & 0x3f));
      }
      uVar5 = uVar4 + (0x4e - (short)uVar14) * 0x400 | uVar5;
    }
    break;
  case 3:
    uVar6 = *(uint *)(a + 8);
    uVar2 = *(uint *)a;
    uVar7 = *(uint *)(a + 4);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar2 == 0 && uVar6 == 0) && uVar7 == 0) {
      uVar5 = 0;
    }
    else {
      uVar14 = (int)uVar6 >> 0x1f;
      uVar8 = (uint)(uVar7 != 0);
      if (uVar7 == 0) {
        uVar8 = (uint)(uVar2 != 0);
      }
      bVar1 = (int)uVar14 < 0;
      local_48[2] = uVar6;
      local_48[0] = uVar2;
      if (bVar1) {
        local_48[2] = -uVar6 - uVar8;
        local_48[0] = -uVar2;
      }
      local_48[1] = uVar7;
      if (bVar1) {
        local_48[1] = -(uVar7 + (uVar2 != 0));
      }
      local_48[3] = uVar14;
      if (bVar1) {
        local_48[3] = -(uVar14 + (uVar6 != 0) + (uint)(-uVar6 < uVar8));
      }
      iVar9 = LZCOUNT(local_48[0]) + 0x20;
      if (local_48[1] != 0) {
        iVar9 = LZCOUNT(local_48[1]);
      }
      uVar8 = LZCOUNT(local_48[2]) + 0x20;
      if (local_48[3] != 0) {
        uVar8 = LZCOUNT(local_48[3]);
      }
      uVar11 = iVar9 + 0x40;
      if (local_48[2] != 0 || local_48[3] != 0) {
        uVar11 = uVar8;
      }
      uVar5 = (ushort)((int)uVar6 >> 0x1f) & 0x8000;
      uVar8 = uVar11 ^ 0x7f;
      if (uVar8 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar4 = (ushort)(local_48[0] << (10 - uVar8 & 0xf)) ^ 0x400;
      }
      else {
        local_48[7] = 0;
        local_48[6] = 0;
        local_48[5] = 0;
        local_48[4] = 0;
        if (0xf < uVar8) {
          return uVar5 | 0x7c00;
        }
        uVar3 = 0x74 - uVar11;
        uVar13 = uVar3 >> 3 & 0xc;
        uVar8 = 0x40 - LZCOUNT(~uVar7 & uVar7 - 1);
        if (uVar2 != 0) {
          uVar8 = 0x20 - LZCOUNT(~uVar2 & uVar2 - 1);
        }
        iVar9 = 0x40 - LZCOUNT(~uVar14 & uVar14 - 1);
        if (uVar6 != 0) {
          iVar9 = 0x20 - LZCOUNT(~uVar6 & uVar6 - 1);
        }
        uVar6 = iVar9 + 0x40;
        if (uVar2 != 0 || uVar7 != 0) {
          uVar6 = uVar8;
        }
        uVar4 = (ushort)((((*(uint *)((int)local_48 + uVar13) >> (uVar3 & 0x1f) |
                           (*(int *)((int)local_48 + uVar13 + 4) << 1) << (uVar3 & 0x1f ^ 0x1f)) ^
                          0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar6 == (uVar3 & 0x7f));
      }
      uVar5 = uVar4 + (-0x72 - (short)uVar11) * 0x400 | uVar5;
    }
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    uVar2 = *(uint *)(a + 0xc);
    uVar8 = *(uint *)(a + 4);
    uVar6 = *(uint *)(a + 8);
    uVar7 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar7 == 0 && uVar6 == 0) && (uVar8 == 0 && uVar2 == 0)) {
      uVar5 = 0;
    }
    else {
      bVar1 = (int)uVar2 < 0;
      uVar14 = (uint)(uVar8 != 0);
      if (uVar8 == 0) {
        uVar14 = (uint)(uVar7 != 0);
      }
      local_48[8] = uVar7;
      if (bVar1) {
        local_48[8] = -uVar7;
      }
      local_48[10] = uVar6;
      if (bVar1) {
        local_48[10] = -uVar6 - uVar14;
      }
      local_48[9] = uVar8;
      if (bVar1) {
        local_48[9] = -(uVar8 + (uVar7 != 0));
      }
      local_48[0xb] = uVar2;
      if (bVar1) {
        local_48[0xb] = -(uVar2 + (uVar6 != 0) + (uint)(-uVar6 < uVar14));
      }
      iVar9 = LZCOUNT(local_48[8]) + 0x20;
      if (local_48[9] != 0) {
        iVar9 = LZCOUNT(local_48[9]);
      }
      uVar14 = LZCOUNT(local_48[10]) + 0x20;
      if (local_48[0xb] != 0) {
        uVar14 = LZCOUNT(local_48[0xb]);
      }
      uVar11 = iVar9 + 0x40;
      if (local_48[10] != 0 || local_48[0xb] != 0) {
        uVar11 = uVar14;
      }
      uVar5 = (ushort)((int)uVar2 >> 0x1f) & 0x8000;
      uVar14 = uVar11 ^ 0x7f;
      if (uVar14 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar4 = (ushort)(local_48[8] << (10 - uVar14 & 0xf)) ^ 0x400;
      }
      else {
        local_48[0xf] = 0;
        local_48[0xe] = 0;
        local_48[0xd] = 0;
        local_48[0xc] = 0;
        if (0xf < uVar14) {
          return uVar5 | 0x7c00;
        }
        uVar3 = 0x74 - uVar11;
        uVar13 = uVar3 >> 3 & 0xc;
        uVar14 = 0x40 - LZCOUNT(~uVar8 & uVar8 - 1);
        if (uVar7 != 0) {
          uVar14 = 0x20 - LZCOUNT(~uVar7 & uVar7 - 1);
        }
        iVar9 = 0x40 - LZCOUNT(~uVar2 & uVar2 - 1);
        if (uVar6 != 0) {
          iVar9 = 0x20 - LZCOUNT(~uVar6 & uVar6 - 1);
        }
        uVar6 = iVar9 + 0x40;
        if (uVar7 != 0 || uVar8 != 0) {
          uVar6 = uVar14;
        }
        uVar4 = (ushort)((((*(uint *)((int)local_48 + uVar13 + 0x20) >> (uVar3 & 0x1f) |
                           (*(int *)((int)local_48 + uVar13 + 0x24) << 1) << (uVar3 & 0x1f ^ 0x1f))
                          ^ 0x800) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar6 == (uVar3 & 0x7f));
      }
      uVar5 = uVar4 + (-0x72 - (short)uVar11) * 0x400 | uVar5;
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
      puVar10 = (uint *)(a + iVar12 * 4);
      uVar2 = *puVar10;
      do {
                    /* Unresolved local var: u32 l@[???] */
        iVar9 = LZCOUNT(*puVar10 ^ (int)uVar2 >> 0x1f) + iVar9;
        if (*puVar10 != (int)uVar2 >> 0x1f) break;
        puVar10 = puVar10 + -1;
        bVar1 = iVar12 != 0;
        iVar12 = iVar12 + -1;
      } while (bVar1);
    }
    uVar6 = (uVar6 << 3 | 1) - iVar9;
    uVar2 = uVar6 - 0xe;
    if (uVar6 < uVar2) {
      uVar2 = 0;
    }
    if (uVar2 >> 5 != 0) {
      iVar9 = (uVar2 >> 5) << 2;
      do {
        if (*(int *)a != 0) break;
        iVar9 = iVar9 + -4;
        a = a + 4;
      } while (iVar9 != 0);
    }
    ldexp__func_87(in_f12,uVar2);
    uVar5 = extraout_v0;
  }
  return uVar5;
}

