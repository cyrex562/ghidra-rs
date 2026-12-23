
/* WARNING: Removing unreachable block (ram,0x0007af98) */

void __fixunsdfei(u8 *r,usize bits,f64 a)

{
  bool bVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  byte *pbVar5;
  int iVar6;
  ulonglong uVar7;
  u128 *puVar8;
  uint uVar9;
  undefined4 uVar11;
  ulonglong uVar10;
  undefined4 uVar13;
  longlong lVar12;
  uint uVar14;
  ulonglong uVar15;
  uint uVar16;
  f64 in_f1;
  u64 uVar17;
  uint local_28;
  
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
  uVar10 = (ulonglong)(bits >> 3) & 0x1fff;
  uVar11 = (undefined4)uVar10;
  lVar12 = ((ulonglong)bits & 7) - 1;
  uVar13 = (undefined4)lVar12;
  uVar7 = (uVar10 + (((ulonglong)bits & 7) - (lVar12 + (ulonglong)((bits & 7) == 0))) + uVar7) - 1 &
          -uVar7;
  uVar10 = (uVar7 & 0xffffffff) >> 2 & 0x3fff;
  uVar9 = (uint)uVar10;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f64) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u53 int@[???] */
  if (uVar9 < 2) {
    if (uVar10 == 0) {
      return;
    }
    if (uVar10 == 1) {
      if (2147483648.0 <= (double)in_f1) {
        *(uint *)r = (int)((double)in_f1 - 2147483648.0) ^ 0x80000000;
        return;
      }
      *(int *)r = (int)(double)in_f1;
      return;
    }
  }
  else {
    if (uVar10 == 4) {
      puVar8 = __fixunsdfti(in_f1);
      *(u128 **)r = puVar8;
      *(uint *)(r + 4) = uVar9;
      *(undefined4 *)(r + 8) = uVar11;
      *(undefined4 *)(r + 0xc) = uVar13;
      return;
    }
    if (uVar10 == 3) {
      __fixunsdfti(in_f1);
      *(uint *)r = uVar9;
      *(undefined4 *)(r + 4) = uVar11;
      *(undefined4 *)(r + 8) = uVar13;
      return;
    }
    if (uVar10 == 2) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      uVar17 = __fixunsdfdi(in_f1);
      *(int *)(r + 4) = (int)uVar17;
      *(int *)r = (int)(uVar17 >> 0x20);
      return;
                    /* Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: usize limbs_len@[???] */
    }
  }
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: math.frexp.Frexp(f64) result@[???] */
  uVar7 = uVar7 & 0xffff;
  local_28 = (uint)((ulonglong)in_f1 >> 0x20);
  uVar10 = 0;
  if (((local_28 >> 0x14) - 1 & 0x7ff) < 0x7fe) {
    uVar10 = (ulonglong)(local_28 >> 0x14) & 0x7ff;
    bVar1 = uVar10 < 0x434;
    if (bVar1) {
      uVar10 = 0x433;
    }
    uVar10 = uVar10 - 0x80000433 & 0x7fffffff;
    if (!bVar1) {
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
      in_f1 = (f64)((ulonglong)in_f1 & 0x800fffffffffffff | 0x4330000000000000);
    }
  }
  uVar17 = __fixunsdfdi(in_f1);
  uVar9 = (uint)(uVar17 >> 0x20);
  if (uVar7 == 0) {
    r = (u8 *)0x1;
  }
  else {
    lVar12 = ZEXT48(r) - 4;
    do {
      *(undefined4 *)(lVar12 + 4) = 0;
      uVar15 = lVar12 + 8;
      lVar12 = lVar12 + 4;
    } while ((uVar15 & 0xffffffff) != (ZEXT48(r) + uVar7 & 0xffffffff));
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_reg29(r29)]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u56 write_value@[???]
                       Unresolved local var: u8 head@[???] */
  iVar6 = (int)((uVar10 & 4) + 0x3c >> 3);
  pbVar5 = r + ((int)uVar7 - ((int)(uVar10 >> 3) + iVar6));
  bVar2 = pbVar5[iVar6 + -1];
  iVar4 = (int)(uVar10 & 7);
  uVar14 = uVar9 << iVar4 | (uint)uVar17 >> (0x20U - iVar4 & 0x3f);
  iVar3 = (uint)uVar17 << iVar4;
  if ((int)((uint)(uVar10 << 0x1d) | (uint)(uVar10 >> 3)) >> 0x1d < 0) {
                    /* Unresolved local var: u6 tail_len@[???] */
    uVar16 = (uint)uVar10 + 5 & 7;
    *pbVar5 = *pbVar5 & (byte)(-1 << uVar16) | (byte)(uVar9 >> (0x35 - uVar16 & 0x1f));
  }
  else if ((uVar10 & 7) != 3) {
                    /* Unresolved local var: u8 tail@[???] */
    uVar14 = ((uint)*pbVar5 & -2 << ((uint)uVar10 & 7 | 4)) << 0x10 | uVar14;
  }
  pbVar5[iVar6 + -7] = (byte)(uVar14 >> 0x10);
  pbVar5[iVar6 + -6] = (byte)(uVar14 >> 8);
  pbVar5[iVar6 + -4] = (byte)((uint)iVar3 >> 0x18);
  pbVar5[iVar6 + -3] = (byte)((uint)iVar3 >> 0x10);
  pbVar5[iVar6 + -5] = (byte)uVar14;
  pbVar5[iVar6 + -2] = (byte)((uint)iVar3 >> 8);
  pbVar5[iVar6 + -1] = (byte)iVar3 | bVar2 & ~(byte)(-1 << iVar4);
  return;
}

