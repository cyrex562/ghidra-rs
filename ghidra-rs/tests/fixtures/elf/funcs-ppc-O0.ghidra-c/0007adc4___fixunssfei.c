
/* WARNING: Removing unreachable block (ram,0x0007af64) */

void __fixunssfei(u8 *r,usize bits,f32 a)

{
  bool bVar1;
  byte bVar2;
  float fVar3;
  byte bVar4;
  byte *pbVar5;
  int iVar6;
  ulonglong uVar7;
  u128 *puVar8;
  uint uVar9;
  undefined4 uVar11;
  ulonglong uVar10;
  undefined4 uVar13;
  longlong lVar12;
  int iVar14;
  ulonglong uVar15;
  f32 a_00;
  double in_f1;
  u64 uVar16;
  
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
                       Unresolved local var: math.frexp.Frexp(f32) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u24 int@[???] */
  if (uVar9 < 2) {
    if (uVar10 == 0) {
      return;
    }
    if (uVar10 == 1) {
      if (2147483648.0 <= in_f1) {
        *(uint *)r = (int)(in_f1 - 2147483648.0) ^ 0x80000000;
        return;
      }
      *(int *)r = (int)in_f1;
      return;
    }
  }
  else {
    a_00 = (f32)((ulonglong)in_f1 >> 0x20);
    if (uVar10 == 4) {
      puVar8 = __fixunssfti(a_00);
      *(u128 **)r = puVar8;
      *(uint *)(r + 4) = uVar9;
      *(undefined4 *)(r + 8) = uVar11;
      *(undefined4 *)(r + 0xc) = uVar13;
      return;
    }
    if (uVar10 == 3) {
      __fixunssfti(a_00);
      *(uint *)r = uVar9;
      *(undefined4 *)(r + 4) = uVar11;
      *(undefined4 *)(r + 8) = uVar13;
      return;
    }
    if (uVar10 == 2) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      uVar16 = __fixunssfdi(a_00);
      *(int *)(r + 4) = (int)uVar16;
      *(int *)r = (int)(uVar16 >> 0x20);
      return;
                    /* Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: usize limbs_len@[???] */
    }
  }
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???]
                       Unresolved local var: u8 e@[???] */
  fVar3 = (float)in_f1;
  uVar7 = uVar7 & 0xffff;
  uVar10 = 0;
  if ((((uint)fVar3 >> 0x17) - 1 & 0xff) < 0xfe) {
    uVar10 = (ulonglong)((uint)fVar3 >> 0x17) & 0xff;
    bVar1 = uVar10 < 0x97;
    if (bVar1) {
      uVar10 = 0x96;
    }
    uVar10 = uVar10 - 0x80000096 & 0x7fffffff;
    if (!bVar1) {
                    /* Unresolved local var: u32 mantissa_mask@[???]
                       Unresolved local var: u32 repr@[???]
                       Unresolved local var: i32 exponent@[???] */
      in_f1 = (double)(float)((uint)fVar3 & 0x807fffff | 0x4b000000);
    }
  }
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
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u24 write_value@[???] */
  uVar15 = uVar10 & 7;
  iVar6 = (int)(uVar15 + 0x1f >> 3);
  pbVar5 = r + ((int)uVar7 - ((int)(uVar10 >> 3) + iVar6));
  bVar2 = pbVar5[iVar6 + -1];
  iVar14 = (int)uVar15;
  bVar4 = (byte)(-1 << iVar14);
  if (uVar15 != 0) {
                    /* Unresolved local var: u5 tail_len@[DW_OP_reg6(r6)] */
    *pbVar5 = *pbVar5 & bVar4 | (byte)((uint)(int)in_f1 >> (0x18U - iVar14 & 0x3f));
  }
  iVar14 = (int)in_f1 << iVar14;
  pbVar5[iVar6 + -3] = (byte)((uint)iVar14 >> 0x10);
  pbVar5[iVar6 + -2] = (byte)((uint)iVar14 >> 8);
  pbVar5[iVar6 + -1] = (byte)iVar14 | bVar2 & ~bVar4;
  return;
}

