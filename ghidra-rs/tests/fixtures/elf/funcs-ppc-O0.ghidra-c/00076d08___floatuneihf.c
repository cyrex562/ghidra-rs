
u16 __floatuneihf(u8 *a,usize bits)

{
  bool bVar1;
  uint uVar2;
  f16 fVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  ushort uVar10;
  undefined1 *puVar9;
  uint uVar11;
  uint uVar13;
  longlong lVar12;
  u8 *puVar14;
  uint uVar15;
  int iVar16;
  ulonglong uVar17;
  undefined1 local_38 [12];
  uint local_2c [5];
  undefined1 local_18 [12];
  uint local_c [3];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar6 = 1;
  }
  else {
    uVar6 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar6) {
      uVar6 = 8;
    }
  }
  uVar7 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar6 & -uVar6;
  uVar6 = (uVar7 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  uVar4 = 0;
  if ((uint)uVar6 < 2) {
    if (uVar6 == 0) goto LAB_0007732c;
    if (uVar6 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
      uVar8 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
      if (uVar8 == 0) goto LAB_0007732c;
      uVar6 = LZCOUNT(uVar8);
      uVar7 = uVar6 ^ 0x1f;
      if (uVar7 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar4 = (ulonglong)(uVar8 << (10U - (int)uVar7 & 0xf)) ^ 0x400;
      }
      else {
        uVar4 = 0x7c00;
        if (0xf < uVar7) goto LAB_0007732c;
        uVar11 = 0x14U - (int)uVar6 & 0x1f;
        uVar4 = (((ulonglong)(uVar8 >> uVar11) ^ 0x800) + 1 & 0xffffffff) >> 1 & 0x7fff &
                ~(ulonglong)(0x20U - (int)LZCOUNT(uVar8 - 1 & ~uVar8) == uVar11);
      }
      uVar6 = 0x2e - uVar6;
      goto LAB_00077324;
    }
LAB_00076ec0:
    uVar7 = uVar7 & 0xffff;
    lVar5 = 0;
                    /* Unresolved local var: usize clsb@[???] */
    if (uVar7 != 0) {
      lVar12 = ZEXT48(a) - 4;
      do {
                    /* Unresolved local var: u32 l@[???] */
        uVar6 = uVar6 - 1;
        lVar12 = lVar12 + 4;
        lVar5 = LZCOUNT(*(int *)lVar12) + lVar5;
        if (*(int *)lVar12 != 0) break;
      } while ((uVar6 & 0xffffffff) != 0);
    }
    uVar6 = uVar7 * 8 - lVar5;
    if (0xc < uVar6) {
      uVar4 = uVar6 - 0xd;
    }
    uVar6 = (uVar4 & 0xffffffff) >> 5;
    uVar8 = (uint)uVar4;
    if (uVar6 != 0) {
      lVar5 = ZEXT48(a) + uVar7;
      uVar17 = uVar6;
      do {
        lVar5 = lVar5 + -4;
        if (*(int *)lVar5 != 0) {
          uVar11 = 1;
          goto joined_r0x00077008;
        }
        uVar17 = uVar17 - 1;
      } while (uVar17 != 0);
    }
    uVar11 = (uint)((*(uint *)(a + (int)((~uVar6 & 0xffffffff) << 2) + (int)uVar7) &
                    ~(-1 << (uVar8 & 0x1f))) != 0);
joined_r0x00077008:
    puVar14 = (u8 *)0x1;
    if (uVar7 != 0) {
      puVar14 = a;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    iVar16 = (int)uVar7 - (int)((uVar4 & 0xffffffff) >> 3);
                    /* Unresolved local var: u16 little_val@[???] */
    uVar13 = (CONCAT21(CONCAT11(puVar14[iVar16 + -1],puVar14[iVar16 + -2]),puVar14[iVar16 + -1]) &
             0xffff) >> (uVar8 & 7);
    if ((int)((uint)((uVar4 & 0xffffffff) << 0x1d) | (uint)((uVar4 & 0xffffffff) >> 3)) >> 0x1d < 0)
    {
                    /* Unresolved local var: u13 tail_byte@[???]
                       Unresolved local var: u4 tail_bits@[???] */
      uVar11 = ((uint)puVar14[iVar16 + -3] << (0xd - (uVar8 + 5 & 7) & 0x3f) | uVar13) & 0x1fff |
               uVar11;
      if (uVar11 == 0) goto LAB_00076ff8;
LAB_00076fb0:
      uVar6 = LZCOUNT(uVar11);
      if ((uVar6 ^ 0x1f) < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar10 = (ushort)(uVar11 << (10U - (int)(uVar6 ^ 0x1f) & 0xf)) ^ 0x400;
      }
      else {
                    /* Unresolved local var: u5 shift_amt@[DW_OP_constu: 18446744073709551605;
                       DW_OP_breg3(r3): 0; DW_OP_minus; DW_OP_stack_value]
                       Unresolved local var: bool exact_tie@[???] */
        uVar13 = 0x14U - (int)uVar6 & 0x1f;
        uVar10 = (ushort)((((ulonglong)(uVar11 >> uVar13) ^ 0x800) + 1 & 0xffffffff) >> 1) &
                 ~(ushort)(0x20U - (int)LZCOUNT(uVar11 - 1 & ~uVar11) == uVar13);
      }
      fVar3 = (f16)(uVar10 + (short)((0x2e - uVar6 & 0xffffffff) << 10));
    }
    else {
      uVar11 = uVar13 & 0x1fff | uVar11;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
      if (uVar11 != 0) goto LAB_00076fb0;
LAB_00076ff8:
      fVar3 = FLOAT_UNKNOWN;
    }
    fVar3 = ldexp__func_87(fVar3,uVar8);
    uVar4 = (ulonglong)(ushort)fVar3;
    goto LAB_0007732c;
  }
  if ((uint)uVar6 == 2) {
    uVar8 = *(uint *)(a + 4);
    uVar11 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (uVar8 == 0 && uVar11 == 0) goto LAB_0007732c;
    if (uVar11 == 0) {
      uVar6 = LZCOUNT(uVar8) + 0x20;
      uVar7 = uVar6 ^ 0x3f;
      iVar16 = (int)uVar7;
    }
    else {
      uVar6 = LZCOUNT(uVar11);
      uVar7 = uVar6 ^ 0x3f;
      iVar16 = (int)uVar7;
    }
    if (uVar7 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
      uVar4 = (ulonglong)(uVar8 << (10U - iVar16 & 0xf)) ^ 0x400;
      uVar6 = 0x4e - uVar6;
    }
    else {
                    /* Unresolved local var: u6 shift_amt@[???] */
      if (uVar8 == 0) {
        uVar13 = 0x40 - (int)LZCOUNT(uVar11 - 1 & ~uVar11);
      }
      else {
        uVar13 = 0x20 - (int)LZCOUNT(uVar8 - 1 & ~uVar8);
      }
      uVar4 = 0x7c00;
      if (0xf < uVar7) goto LAB_0007732c;
      uVar15 = 0x34U - (int)uVar6 & 0x3f;
      uVar4 = (((ulonglong)
                (uVar8 >> uVar15 | uVar11 << (0x20 - uVar15 & 0x3f) |
                uVar11 >> (uVar15 - 0x20 & 0x3f)) ^ 0x800) + 1 & 0xffffffff) >> 1 & 0x7fff &
              ~(ulonglong)(uVar13 == uVar15);
      uVar6 = 0x4e - uVar6;
    }
  }
  else {
    if (uVar6 == 3) {
      uVar8 = *(uint *)(a + 8);
      uVar11 = *(uint *)a;
      uVar13 = *(uint *)(a + 4);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
      if ((uVar8 == 0 && uVar11 == 0) && uVar13 == 0) goto LAB_0007732c;
      if (uVar13 == 0) {
        lVar5 = LZCOUNT(uVar8) + 0x20;
        if (uVar11 != 0) goto LAB_00076ea8;
LAB_00077044:
        uVar6 = lVar5 + 0x40;
        uVar7 = uVar6 ^ 0x7f;
        iVar16 = (int)uVar7;
      }
      else {
        lVar5 = LZCOUNT(uVar13);
        if (uVar11 == 0) goto LAB_00077044;
LAB_00076ea8:
        uVar6 = LZCOUNT(uVar11) + 0x20;
        uVar7 = uVar6 ^ 0x7f;
        iVar16 = (int)uVar7;
      }
      if (uVar7 < 0xb) goto LAB_000770b4;
      if (uVar8 == 0) {
        uVar15 = 0x40 - (int)LZCOUNT(uVar13 - 1 & ~uVar13);
        bVar1 = uVar13 == 0;
        if (uVar11 != 0) goto LAB_00077074;
LAB_00077214:
        iVar16 = 0x40;
      }
      else {
        uVar15 = 0x20 - (int)LZCOUNT(uVar8 - 1 & ~uVar8);
        bVar1 = uVar8 == 0 && uVar13 == 0;
        if (uVar11 == 0) goto LAB_00077214;
LAB_00077074:
        iVar16 = 0x20 - (int)LZCOUNT(uVar11 - 1 & ~uVar11);
      }
      if (bVar1) {
        uVar15 = iVar16 + 0x40;
      }
      uVar4 = 0x7c00;
      if (0xf < uVar7) goto LAB_0007732c;
      iVar16 = -((uint)((0x74 - uVar6 & 0xffffffff) >> 3) & 0xc);
      puVar9 = local_38 + iVar16;
      uVar8 = *(uint *)((int)local_2c + iVar16);
      uVar11 = (uint)(0x74 - uVar6);
      uVar15 = uVar15 ^ uVar11 & 0x7f;
LAB_000772f0:
      uVar4 = (((ulonglong)
                (*(int *)(puVar9 + 8) << (0x20 - (uVar11 & 0x1f) & 0x3f) | uVar8 >> (uVar11 & 0x1f))
               ^ 0x800) + 1 & 0xffffffff) >> 1 & 0x7fff & ~(ulonglong)(uVar15 == 0);
    }
    else {
      if (uVar6 != 4) goto LAB_00076ec0;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
      uVar8 = *(uint *)(a + 0xc);
      uVar11 = *(uint *)(a + 8);
      uVar13 = *(uint *)a;
      uVar2 = *(uint *)(a + 4);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
      if ((uVar8 == 0 && uVar2 == 0) && (uVar11 == 0 && uVar13 == 0)) goto LAB_0007732c;
      if (uVar13 == 0) {
        uVar6 = LZCOUNT(uVar2) + 0x20;
        if (uVar11 != 0) goto LAB_00076de0;
LAB_00077094:
        lVar5 = LZCOUNT(uVar8) + 0x20;
        if (uVar2 == 0 && uVar13 == 0) goto LAB_000770a4;
      }
      else {
        uVar6 = LZCOUNT(uVar13);
        if (uVar11 == 0) goto LAB_00077094;
LAB_00076de0:
        lVar5 = LZCOUNT(uVar11);
        if (uVar2 == 0 && uVar13 == 0) {
LAB_000770a4:
          uVar6 = lVar5 + 0x40;
        }
      }
      uVar7 = uVar6 ^ 0x7f;
      iVar16 = (int)uVar7;
      if (10 < uVar7) {
        if (uVar8 == 0) {
          uVar15 = 0x40 - (int)LZCOUNT(uVar11 - 1 & ~uVar11);
          if (uVar2 != 0) goto LAB_000770e8;
LAB_00077288:
          iVar16 = 0x40 - (int)LZCOUNT(uVar13 - 1 & ~uVar13);
        }
        else {
          uVar15 = 0x20 - (int)LZCOUNT(uVar8 - 1 & ~uVar8);
          if (uVar2 == 0) goto LAB_00077288;
LAB_000770e8:
          iVar16 = 0x20 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
        }
        if (uVar8 == 0 && uVar11 == 0) {
          uVar15 = iVar16 + 0x40;
        }
        uVar4 = 0x7c00;
        if (0xf < uVar7) goto LAB_0007732c;
        uVar11 = (uint)(0x74 - uVar6);
        iVar16 = -((uint)((0x74 - uVar6 & 0xffffffff) >> 3) & 0xc);
        puVar9 = local_18 + iVar16;
        uVar8 = *(uint *)((int)local_c + iVar16);
        uVar15 = uVar15 ^ uVar11 & 0x7f;
        goto LAB_000772f0;
      }
LAB_000770b4:
      uVar4 = (ulonglong)(uVar8 << (10U - iVar16 & 0xf)) ^ 0x400;
    }
    uVar6 = -uVar6 - 0x72;
  }
LAB_00077324:
  uVar4 = uVar4 + (uVar6 & 0x3fffff) * 0x400;
LAB_0007732c:
  return (u16)uVar4;
}

