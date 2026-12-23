
/* WARNING: Removing unreachable block (ram,0x0007e100) */
/* WARNING: Removing unreachable block (ram,0x0007e1a4) */

void __fixhfei(u8 *r,usize bits,u16 a)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  f16 fVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  uint uVar10;
  ushort uVar11;
  undefined6 in_register_00000028;
  uint uVar12;
  ulonglong uVar13;
  int iVar14;
  u8 *puVar15;
  uint uVar16;
  ulonglong uVar17;
  uint uVar18;
  uint uVar19;
  ulonglong uVar20;
  int local_54 [7];
  int local_38 [14];
  
  uVar6 = CONCAT62(in_register_00000028,a);
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar13 = 1;
  }
  else {
    uVar13 = (ulonglong)
             (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                               0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar13) {
      uVar13 = 8;
    }
  }
  uVar20 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar13 & -uVar13;
  uVar13 = (uVar20 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f16) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i12 int@[???] */
  if ((uint)uVar13 < 2) {
    if (uVar13 == 0) {
      return;
    }
    if (uVar13 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i32 result@[???] */
      uVar13 = (uVar6 & 0xffffffff) >> 10 & 0x1f;
      uVar10 = 0;
      if (0xe < uVar13) {
        if (uVar13 == 0x1f) {
          uVar10 = 0x80000000 - ((uint)((uVar6 & 0xffffffff) >> 0xf) ^ 1);
        }
        else {
          uVar10 = a & 0x3ff | 0x400;
          iVar14 = (int)((uVar6 & 0xffffffff) >> 10);
          if (uVar13 < 0x19) {
            uVar10 = uVar10 >> (9U - iVar14 & 0xf);
          }
          else {
            uVar10 = uVar10 << (iVar14 + 7U & 0x1f);
          }
          if ((short)a < 0) {
            *(uint *)r = -uVar10;
            return;
          }
        }
      }
      *(uint *)r = uVar10;
      return;
    }
  }
  else {
    if ((uint)uVar13 == 2) {
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i64 result@[???] */
      uVar13 = (uVar6 & 0xffffffff) >> 10 & 0x1f;
      uVar19 = 0;
      uVar10 = 0;
      if (0xe < uVar13) {
        if (uVar13 == 0x1f) {
          uVar10 = 0xffffffff;
          uVar16 = 0;
          uVar19 = 0x7fffffff;
          uVar12 = 0x80000000;
        }
        else {
          uVar10 = a & 0x3ff | 0x400;
          if (uVar13 < 0x19) {
            uVar10 = uVar10 >> (9U - (int)((uVar6 & 0xffffffff) >> 10) & 0xf);
            uVar19 = 0;
          }
          else {
            uVar16 = (int)uVar13 + 0x27U & 0x3f;
            uVar19 = uVar10 >> (0x20 - uVar16 & 0x3f) | uVar10 << (uVar16 - 0x20 & 0x3f);
            uVar10 = uVar10 << uVar16;
          }
          uVar16 = -uVar10;
          uVar12 = -((uVar10 != 0) + uVar19);
        }
        if ((short)a < 0) {
          uVar19 = uVar12;
          uVar10 = uVar16;
        }
      }
      *(uint *)r = uVar19;
      *(uint *)(r + 4) = uVar10;
      return;
    }
    if (uVar13 == 3) {
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i128 result@[???] */
      uVar20 = (uVar6 & 0xffffffff) >> 10 & 0x1f;
      uVar13 = 0;
      uVar10 = 0;
      uVar19 = 0;
      if (0xe < uVar20) {
        if (uVar20 == 0x1f) {
          uVar13 = -((~uVar6 & 0xffffffff) >> 0xf & 1);
          uVar10 = (uint)uVar13;
          uVar19 = uVar10;
        }
        else {
          if (uVar20 < 0x19) {
            uVar12 = 0;
            uVar16 = (a & 0x3ff | 0x400) >> (9U - (int)((uVar6 & 0xffffffff) >> 10) & 0xf);
            uVar6 = 0;
          }
          else {
            uVar19 = (uint)(uVar20 + 0x67) & 0x1f;
            uVar12 = (uint)(uVar20 + 0x67 >> 3) & 0xc;
            uVar16 = *(uint *)((int)local_54 + uVar12 + 8);
            uVar10 = *(uint *)((int)local_54 + uVar12 + 4);
            uVar6 = (ulonglong)(uVar10 << uVar19 | uVar16 >> (0x20 - uVar19 & 0x3f));
            uVar12 = *(int *)((int)local_54 + uVar12) << uVar19 | uVar10 >> (0x20 - uVar19 & 0x3f);
            uVar16 = uVar16 << uVar19;
          }
          uVar10 = -uVar16;
          uVar13 = -((uVar16 != 0) + uVar6);
          uVar19 = -((uVar6 != 0 || -uVar6 < (ulonglong)(uVar16 != 0)) + uVar12);
          if (-1 < (short)a) {
            uVar13 = uVar6;
            uVar10 = uVar16;
            uVar19 = uVar12;
          }
        }
      }
      *(uint *)r = uVar19;
      *(int *)(r + 4) = (int)uVar13;
      *(uint *)(r + 8) = uVar10;
      return;
    }
    if (uVar13 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i128 result@[???] */
      uVar20 = (uVar6 & 0xffffffff) >> 10 & 0x1f;
      uVar13 = 0;
      uVar19 = 0;
      iVar14 = 0;
      uVar10 = 0;
      if (0xe < uVar20) {
        if (uVar20 == 0x1f) {
          uVar6 = (uVar6 & 0xffffffff) >> 0xf ^ 1;
          bVar2 = uVar6 != 0;
          uVar13 = -(ulonglong)bVar2;
          iVar14 = -(uint)bVar2;
          uVar19 = 0x80000000 - bVar2;
          uVar10 = -(int)uVar6;
        }
        else {
          if (uVar20 < 0x19) {
            uVar10 = (a & 0x3ff | 0x400) >> (9U - (int)((uVar6 & 0xffffffff) >> 10) & 0xf);
            uVar6 = 0;
          }
          else {
            uVar12 = (uint)(uVar20 + 0x67) & 0x1f;
            uVar18 = 0x20 - uVar12;
            uVar4 = (uint)(uVar20 + 0x67 >> 3) & 0xc;
            uVar10 = *(uint *)((int)local_38 + uVar4 + 0xc);
            uVar19 = *(uint *)((int)local_38 + uVar4 + 8);
            uVar16 = *(uint *)((int)local_38 + uVar4 + 4);
            uVar6 = (ulonglong)(uVar19 << uVar12 | uVar10 >> (uVar18 & 0x3f));
            uVar13 = (ulonglong)(uVar16 << uVar12 | uVar19 >> (uVar18 & 0x3f));
            uVar19 = *(int *)((int)local_38 + uVar4) << uVar12 | uVar16 >> (uVar18 & 0x3f);
            uVar10 = uVar10 << uVar12;
          }
          iVar14 = (int)uVar6;
          bVar1 = -uVar6 < (ulonglong)(uVar10 != 0);
          bVar2 = uVar13 != 0;
          uVar20 = -uVar13;
          if ((short)a < 0) {
            uVar13 = -((uVar6 != 0 || bVar1) + uVar13);
            iVar14 = -((uint)(uVar10 != 0) + iVar14);
            uVar19 = -((bVar2 || uVar20 < (uVar6 != 0 || bVar1)) + uVar19);
            uVar10 = -uVar10;
          }
        }
      }
      *(uint *)r = uVar19;
      *(int *)(r + 4) = (int)uVar13;
      *(int *)(r + 8) = iVar14;
      *(uint *)(r + 0xc) = uVar10;
      return;
    }
  }
                    /* Unresolved local var: u5 e@[???]
                       Unresolved local var: math.frexp.Frexp(f16) result@[???]
                       Unresolved local var: u16 v@[???]
                       Unresolved local var: u10 m@[???] */
  uVar7 = (uVar6 & 0xffffffff) >> 10 & 0x1f;
  uVar13 = (uVar6 & 0xffffffff) >> 10;
  uVar17 = 0;
  uVar8 = uVar6;
  if (uVar7 != 0x1f) {
    if (uVar7 == 0) {
      if ((a & 0x3ff) != 0) {
                    /* Unresolved local var: u4 offset@[???]
                       Unresolved local var: u4 shift@[???] */
        uVar8 = LZCOUNT((int)((uVar6 & 0xffffffff) << 0x16));
                    /* Unresolved local var: bool is_shl@[???] */
        if ((uVar8 & 0xf) < 9) {
          uVar7 = (ulonglong)(uint)((int)uVar6 << ((int)uVar8 + 1U & 0xf)) & 0x3ff;
        }
        else {
          uVar7 = 0;
        }
        uVar17 = -uVar8 - 0xe;
        uVar8 = uVar7 | (ulonglong)a & 0x8000 | 0x3800;
      }
    }
    else {
      uVar17 = ((uVar6 & 0xffffffff) >> 10 & 0x1f) - 0xe;
      uVar8 = (ulonglong)a & 0x83ff | 0x3800;
    }
  }
  lVar9 = 0xc;
  if ((uVar17 & 0xffffffff) != (uVar20 & 0xffff) << 3) {
    lVar9 = 0xb;
  }
  uVar17 = uVar17 - lVar9;
  if (0 < (longlong)uVar17) {
    fVar5 = ldexp__func_87((f16)uVar8,(i32)lVar9);
    uVar6 = (ulonglong)(ushort)fVar5;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i32 result@[???] */
    uVar13 = (ulonglong)((ushort)fVar5 >> 10);
  }
  uVar8 = uVar13 & 0x1f;
  uVar7 = 0;
  if (0xe < uVar8) {
    if (uVar8 == 0x1f) {
      uVar7 = -((uVar6 & 0xffffffff) >> 0xf & 1 ^ 1) - 0x80000000;
    }
    else {
      uVar10 = (uint)uVar6 & 0x3ff | 0x400;
      if (uVar8 < 0x19) {
        uVar10 = uVar10 >> (9U - (int)uVar13 & 0xf);
      }
      else {
        uVar10 = uVar10 << ((int)uVar13 + 7U & 0x1f);
      }
      uVar7 = (ulonglong)uVar10;
      if ((short)uVar6 < 0) {
        uVar7 = -uVar7;
      }
    }
  }
                    /* Unresolved local var: u32 sign_bits@[???] */
  uVar6 = uVar17 & ~(longlong)((int)uVar17 >> 0x1f);
  puVar15 = r + -4;
  iVar14 = (int)((uint)((uVar7 & 0xffffffff) << 0x14) | (uint)((uVar7 & 0xffffffff) >> 0xc)) >> 0x1f
  ;
  lVar9 = (((uVar20 & 0xfffc) - 8 & 0xffffffff) >> 2) + 1;
  do {
    puVar15 = puVar15 + 4;
    *(int *)puVar15 = iVar14;
    lVar9 = lVar9 + -1;
  } while (lVar9 != 0);
  iVar3 = (int)(uVar20 & 0xffff);
  uVar10 = (uint)uVar6;
  *(int *)(r + iVar3 + -4) = iVar14 << (uVar10 & 0x3f);
  puVar15 = (u8 *)0x1;
  if ((uVar20 & 0xffff) != 0) {
    puVar15 = r;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u16 write_value@[???] */
  uVar19 = (uint)uVar7 & 0xfff;
  iVar14 = iVar3 - (int)((uVar6 + 0x13 & 0xffffffff) >> 3);
  uVar11 = (ushort)(uVar19 << (uVar10 & 0x3f)) |
           (ushort)puVar15[iVar3 + -1] & ~(ushort)(-1 << (uVar10 & 0x3f));
  if ((int)uVar17 < 5) {
    if (-1 < (int)((uint)((uVar6 & 0xffffffff) << 0x1d) | (uint)((uVar6 & 0xffffffff) >> 3)) >> 0x1d
       ) {
                    /* Unresolved local var: u3 tail_len@[???]
                       Unresolved local var: u8 tail@[???] */
      uVar11 = (ushort)(((ulonglong)puVar15[iVar14] & (ulonglong)(uint)(-2 << (uVar10 + 3 & 7))) <<
                       8) | uVar11;
    }
  }
  else {
                    /* Unresolved local var: u4 tail_len@[???] */
    puVar15[iVar14] =
         puVar15[iVar14] & (byte)(-1 << (uVar10 & 3)) |
         (byte)(uVar19 >> (0xc - (uVar10 & 3) & 0x3f));
  }
  *(ushort *)(puVar15 + iVar3 + -2) = uVar11;
  return;
}

