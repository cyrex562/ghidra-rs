
/* WARNING: Type propagation algorithm not settling */

u16 __floateihf(u8 *a,usize bits)

{
  bool bVar1;
  int iVar2;
  short sVar3;
  f16 fVar4;
  int iVar5;
  ushort uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  ushort uVar13;
  undefined1 *puVar12;
  ulonglong uVar14;
  uint uVar15;
  u8 *puVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  longlong lVar20;
  longlong lVar21;
  longlong lVar22;
  uint uVar23;
  undefined1 local_38 [32];
  undefined1 local_18 [24];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar7 = 1;
  }
  else {
    uVar7 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar7) {
      uVar7 = 8;
    }
  }
  uVar14 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar7 & -uVar7;
  uVar7 = (uVar14 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar7 < 2) {
    if (uVar7 == 0) {
      return 0;
    }
    if (uVar7 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
      uVar15 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???]
                       Unresolved local var: u16 result@[???] */
      if (uVar15 == 0) {
        return 0;
      }
      uVar9 = (uVar15 ^ (int)uVar15 >> 0x1f) - ((int)uVar15 >> 0x1f);
      uVar7 = LZCOUNT(uVar9);
      uVar14 = uVar7 ^ 0x1f;
      uVar13 = (ushort)((int)uVar15 >> 0x1f) & 0x8000;
      if (uVar14 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar6 = (ushort)(uVar9 << (10U - (int)uVar14 & 0xf)) ^ 0x400;
      }
      else {
        if (0xf < uVar14) {
          return uVar13 | 0x7c00;
        }
        uVar10 = 0x14U - (int)uVar7 & 0x1f;
        uVar6 = (ushort)((((ulonglong)(uVar9 >> uVar10) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff &
                ~(ushort)(0x20U - (int)LZCOUNT(uVar15 - 1 & ~uVar15) == uVar10);
      }
      return uVar6 + (0x2e - (short)uVar7) * 0x400 | uVar13;
    }
LAB_0007ad4c:
    uVar8 = uVar14 & 0xffff;
    lVar20 = 0;
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
    if (uVar8 != 0) {
      lVar21 = ZEXT48(a) - 4;
      lVar20 = 0;
      uVar17 = uVar7;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
      do {
        uVar17 = uVar17 - 1;
        lVar21 = lVar21 + 4;
        lVar20 = LZCOUNT(*(uint *)lVar21 ^ *(int *)a >> 0x1f) + lVar20;
        if (*(uint *)lVar21 != *(int *)a >> 0x1f) break;
      } while ((uVar17 & 0xffffffff) != 0);
    }
    uVar18 = (uVar8 << 3 | 1) - lVar20;
    uVar17 = 0;
    if (0xd < uVar18) {
      uVar17 = uVar18 - 0xe;
    }
    uVar18 = (uVar17 & 0xffffffff) >> 5;
    uVar15 = (uint)uVar17;
    if (uVar18 != 0) {
      lVar20 = ZEXT48(a) + (uVar14 & 0xfffc);
      uVar14 = uVar18;
      do {
        lVar20 = lVar20 + -4;
        if (*(int *)lVar20 != 0) {
          uVar9 = 1;
          goto joined_r0x0007aed0;
        }
        uVar14 = uVar14 - 1;
      } while (uVar14 != 0);
    }
    uVar9 = (uint)((*(uint *)(a + (int)((uVar7 - uVar18 & 0xffffffff) << 2) + -4) &
                   ~(-1 << (uVar15 & 0x1f))) != 0);
joined_r0x0007aed0:
    puVar16 = (u8 *)0x1;
    if (uVar8 != 0) {
      puVar16 = a;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    iVar5 = (int)uVar8 - (int)((uVar17 & 0xffffffff) >> 3);
                    /* Unresolved local var: u16 little_val@[???] */
    uVar17 = uVar17 & 7;
    uVar10 = (CONCAT21(CONCAT11(puVar16[iVar5 + -1],puVar16[iVar5 + -2]),puVar16[iVar5 + -1]) &
             0xffff) >> (int)uVar17;
    if (2 < uVar17) {
                    /* Unresolved local var: u14 tail_byte@[???]
                       Unresolved local var: u4 tail_bits@[???] */
      uVar10 = (uint)puVar16[iVar5 - (int)(uVar17 + 0x15 >> 3)] << (0xe - (uVar15 + 6 & 7) & 0x3f) |
               uVar10;
    }
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???]
                       Unresolved local var: u16 result@[???] */
    if ((uVar10 & 0x3fff) == 0 && uVar9 == 0) {
      fVar4 = FLOAT_UNKNOWN;
    }
    else {
      uVar11 = (uVar10 | uVar9) << 0x12 | uVar10 >> 0xe;
      uVar9 = (int)uVar11 >> 0x12;
      uVar11 = (int)uVar11 >> 0x1f;
      uVar11 = (uVar9 ^ uVar11) - uVar11;
      uVar7 = LZCOUNT(uVar11);
      if ((uVar7 ^ 0x1f) < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
        uVar13 = (ushort)(uVar11 << (10U - (int)(uVar7 ^ 0x1f) & 0xf)) ^ 0x400;
      }
      else {
                    /* Unresolved local var: u5 shift_amt@[DW_OP_constu: 18446744073709551605;
                       DW_OP_breg5(r5): 0; DW_OP_minus; DW_OP_stack_value]
                       Unresolved local var: bool exact_tie@[???] */
        uVar23 = 0x14U - (int)uVar7 & 0x1f;
        uVar13 = (ushort)((((ulonglong)(uVar11 >> uVar23) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff
                 & ~(ushort)(0x20U - (int)LZCOUNT(uVar9 - 1 & ~uVar9) == uVar23);
      }
      fVar4 = (f16)(uVar13 + (short)((0x2e - uVar7 & 0xffffffff) << 10) |
                   (short)((ushort)((uVar10 << 0x12) >> 0x10) | (ushort)(uVar10 >> 0x1e)) >> 2 &
                   0x8000U);
    }
    fVar4 = ldexp__func_87(fVar4,uVar15);
    return (u16)fVar4;
  }
  if ((uint)uVar7 == 2) {
    uVar15 = *(uint *)(a + 4);
    uVar9 = *(uint *)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
    if (uVar15 == 0 && uVar9 == 0) {
      return 0;
    }
    uVar7 = (ulonglong)((int)uVar9 >> 0x1f);
    uVar14 = uVar15 ^ uVar7;
    uVar11 = (int)uVar14 - ((int)uVar9 >> 0x1f);
    lVar20 = (uVar9 ^ uVar7) - (uVar7 + (uVar14 < uVar7));
    uVar10 = (uint)lVar20;
    uVar13 = (ushort)((int)uVar9 >> 0x1f);
    if (lVar20 == 0) {
      uVar7 = LZCOUNT(uVar11) + 0x20;
      sVar3 = (short)uVar7;
      iVar2 = (int)uVar7;
      uVar7 = uVar7 ^ 0x3f;
      iVar5 = (int)uVar7;
    }
    else {
      uVar7 = LZCOUNT(uVar10);
      sVar3 = (short)uVar7;
      iVar2 = (int)uVar7;
      uVar7 = uVar7 ^ 0x3f;
      iVar5 = (int)uVar7;
    }
    if (uVar7 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
      uVar6 = (ushort)(uVar11 << (10U - iVar5 & 0xf)) ^ 0x400;
    }
    else {
      sVar3 = (short)iVar2;
                    /* Unresolved local var: u6 shift_amt@[???] */
      if ((ulonglong)uVar15 == 0) {
        uVar15 = 0x40 - (int)LZCOUNT(uVar9 - 1 & ~uVar9);
      }
      else {
        uVar15 = 0x20 - (int)LZCOUNT(uVar15 - 1 & ~uVar15);
      }
      if (0xf < uVar7) {
        return uVar13 & 0x8000 | 0x7c00;
      }
      uVar9 = 0x34U - iVar2 & 0x3f;
      uVar6 = (ushort)((((ulonglong)
                         (uVar11 >> uVar9 | uVar10 << (0x20 - uVar9 & 0x3f) |
                         uVar10 >> (uVar9 - 0x20 & 0x3f)) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff
              & ~(ushort)(uVar15 == uVar9);
    }
    return uVar6 + (0x4e - sVar3) * 0x400 | uVar13 & 0x8000;
  }
  if (uVar7 == 3) {
    uVar15 = *(uint *)(a + 8);
    uVar9 = *(uint *)a;
    uVar10 = *(uint *)(a + 4);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar15 == 0 && uVar9 == 0) && uVar10 == 0) {
      return 0;
    }
    uVar11 = (int)uVar9 >> 0x1f;
    uVar17 = (ulonglong)(int)uVar11;
    uVar14 = uVar15 ^ uVar17;
    uVar8 = uVar10 ^ uVar17;
    iVar5 = (int)uVar14 - uVar11;
    uVar7 = uVar9 ^ uVar17;
    bVar1 = uVar8 - uVar17 < (ulonglong)(uVar14 < uVar17);
    uVar14 = uVar8 - (uVar17 + (uVar14 < uVar17));
    lVar20 = uVar7 - (uVar17 + (uVar8 < uVar17 || bVar1));
    lVar21 = -((uVar7 < uVar17 || uVar7 - uVar17 < (ulonglong)(uVar8 < uVar17 || bVar1)) + uVar17);
    if (lVar21 == 0) {
      uVar7 = LZCOUNT((int)lVar20) + 0x20;
      if ((uVar14 & 0xffffffff) != 0) goto LAB_0007ad34;
LAB_0007af1c:
      lVar22 = LZCOUNT(iVar5) + 0x20;
      if (lVar20 == 0 && lVar21 == 0) goto LAB_0007af2c;
    }
    else {
      uVar7 = LZCOUNT((int)lVar21);
      if ((uVar14 & 0xffffffff) == 0) goto LAB_0007af1c;
LAB_0007ad34:
      lVar22 = LZCOUNT((int)uVar14);
      if (lVar20 == 0 && lVar21 == 0) {
LAB_0007af2c:
        uVar7 = lVar22 + 0x40;
      }
    }
    sVar3 = (short)uVar7;
    uVar14 = uVar7 ^ 0x7f;
    iVar2 = (int)uVar14;
    uVar13 = (ushort)((int)uVar9 >> 0x1f) & 0x8000;
    if (uVar14 < 0xb) goto LAB_0007afa4;
    if ((ulonglong)uVar15 == 0) {
      uVar23 = 0x40 - (int)LZCOUNT(uVar10 - 1 & ~uVar10);
      if ((ulonglong)uVar9 != 0) goto LAB_0007af60;
LAB_0007b088:
      iVar5 = 0x40 - (int)LZCOUNT(uVar11 - 1 & ~uVar11);
    }
    else {
      uVar23 = 0x20 - (int)LZCOUNT(uVar15 - 1 & ~uVar15);
      if (uVar9 == 0) goto LAB_0007b088;
LAB_0007af60:
      iVar5 = 0x20 - (int)LZCOUNT(uVar9 - 1 & ~uVar9);
    }
    if (uVar15 == 0 && uVar10 == 0) {
      uVar23 = iVar5 + 0x40;
    }
    if (0xf < uVar14) {
LAB_0007b13c:
      return uVar13 | 0x7c00;
    }
    puVar12 = local_38;
  }
  else {
    if (uVar7 != 4) goto LAB_0007ad4c;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    uVar15 = *(uint *)(a + 0xc);
    uVar9 = *(uint *)(a + 8);
    uVar10 = *(uint *)a;
    uVar11 = *(uint *)(a + 4);
    uVar14 = (ulonglong)uVar11;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
    if ((uVar15 == 0 && uVar11 == 0) && (uVar9 == 0 && uVar10 == 0)) {
      return 0;
    }
    uVar8 = (ulonglong)((int)uVar10 >> 0x1f);
    uVar7 = uVar15 ^ uVar8;
    uVar17 = uVar9 ^ uVar8;
    iVar5 = (int)uVar7 - ((int)uVar10 >> 0x1f);
    uVar19 = uVar14 ^ uVar8;
    bVar1 = uVar17 - uVar8 < (ulonglong)(uVar7 < uVar8);
    uVar18 = uVar17 - (uVar8 + (uVar7 < uVar8));
    lVar20 = uVar19 - (uVar8 + (uVar17 < uVar8 || bVar1));
    lVar21 = (uVar10 ^ uVar8) -
             (uVar8 + (uVar19 < uVar8 || uVar19 - uVar8 < (ulonglong)(uVar17 < uVar8 || bVar1)));
    if (lVar21 == 0) {
      uVar7 = LZCOUNT((int)lVar20) + 0x20;
      if ((uVar18 & 0xffffffff) != 0) goto LAB_0007abe0;
LAB_0007af80:
      lVar22 = LZCOUNT(iVar5) + 0x20;
      if (lVar20 == 0 && lVar21 == 0) goto LAB_0007af90;
    }
    else {
      uVar7 = LZCOUNT((int)lVar21);
      if ((uVar18 & 0xffffffff) == 0) goto LAB_0007af80;
LAB_0007abe0:
      lVar22 = LZCOUNT((int)uVar18);
      if (lVar20 == 0 && lVar21 == 0) {
LAB_0007af90:
        uVar7 = lVar22 + 0x40;
      }
    }
    sVar3 = (short)uVar7;
    uVar8 = uVar7 ^ 0x7f;
    iVar2 = (int)uVar8;
    uVar13 = (ushort)((int)uVar10 >> 0x1f) & 0x8000;
    if (uVar8 < 0xb) {
LAB_0007afa4:
      uVar6 = (ushort)(iVar5 << (10U - iVar2 & 0xf)) ^ 0x400;
      goto LAB_0007b190;
    }
    if ((ulonglong)uVar15 == 0) {
      uVar23 = 0x40 - (int)LZCOUNT(uVar9 - 1 & ~uVar9);
      if (uVar14 != 0) goto LAB_0007afd8;
LAB_0007b0f4:
      iVar5 = 0x40 - (int)LZCOUNT(uVar10 - 1 & ~uVar10);
    }
    else {
      uVar23 = 0x20 - (int)LZCOUNT(uVar15 - 1 & ~uVar15);
      if (uVar14 == 0) goto LAB_0007b0f4;
LAB_0007afd8:
      iVar5 = 0x20 - (int)LZCOUNT(uVar11 - 1 & ~uVar11);
    }
    if (uVar15 == 0 && uVar9 == 0) {
      uVar23 = iVar5 + 0x40;
    }
    if (0xf < uVar8) goto LAB_0007b13c;
    puVar12 = local_18;
  }
  sVar3 = (short)uVar7;
  uVar9 = (uint)((0x74 - uVar7 & 0xffffffff) >> 3) & 0xc;
  uVar15 = (uint)(0x74 - uVar7);
  uVar10 = uVar15 & 0x1f;
  uVar6 = (ushort)((((ulonglong)
                     (*(int *)(puVar12 + (8 - uVar9)) << (0x20 - uVar10 & 0x3f) |
                     *(uint *)(puVar12 + (0xc - uVar9)) >> uVar10) ^ 0x800) + 1 & 0xffffffff) >> 1)
          & 0x7fff & ~(ushort)(uVar23 == (uVar15 & 0x7f));
LAB_0007b190:
  return uVar6 + (-0x72 - sVar3) * 0x400 | uVar13;
}

