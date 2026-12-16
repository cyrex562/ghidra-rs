
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void __fixtfei(u8 *r,usize bits,compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  bool bVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  byte *pbVar7;
  int iVar8;
  longlong lVar9;
  ulonglong uVar10;
  i128 *piVar13;
  i32 iVar14;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar15;
  ulonglong uVar16;
  longlong lVar17;
  ulonglong uVar18;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar19;
  ulonglong in_r6;
  ulonglong in_r7;
  u8 *puVar20;
  ulonglong in_r8;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar25;
  ulonglong uVar24;
  ulonglong uVar26;
  i64 iVar27;
  int local_60 [8];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar10 = 1;
  }
  else {
    uVar10 = (ulonglong)
             (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                               0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar10) {
      uVar10 = 8;
    }
  }
  uVar26 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar10 & -uVar10;
  uVar10 = (uVar26 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f128) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???] */
  if ((uint)uVar10 < 2) {
    if (uVar10 == 0) {
      return;
    }
    if (uVar10 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
      iVar14 = __fixtfsi(a);
      *(i32 *)r = iVar14;
      return;
    }
  }
  else {
    if ((uint)uVar10 == 2) {
      iVar27 = __fixtfdi(a);
      *(int *)(r + 4) = (int)iVar27;
      *(int *)r = (int)((ulonglong)iVar27 >> 0x20);
      return;
    }
    if (uVar10 == 3) {
      __fixtfti((i128 *)a,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6);
      *(int *)r = (int)in_r6;
      *(int *)(r + 4) = (int)in_r7;
      *(int *)(r + 8) = (int)in_r8;
      return;
    }
    if (uVar10 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      piVar13 = __fixtfti((i128 *)a,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6);
      *(i128 **)r = piVar13;
      *(int *)(r + 4) = (int)in_r6;
      *(int *)(r + 8) = (int)in_r7;
      *(int *)(r + 0xc) = (int)in_r8;
      return;
    }
  }
                    /* Unresolved local var: u15 e@[???]
                       Unresolved local var: math.frexp.Frexp(f128) result@[???] */
  uVar11 = in_r6;
  pcVar19 = a;
  if (((uint)a >> 0x10 & 0x7fff) == 0x7fff) {
    bVar1 = ((uint)a & 0xffff) != 0;
    uVar12 = 0;
    uVar16 = 0;
    if ((in_r8 != 0 || in_r6 != 0) || (in_r7 != 0 || bVar1)) {
      uVar16 = in_r8;
    }
    uVar18 = 0;
    if ((in_r8 != 0 || in_r6 != 0) || (in_r7 != 0 || bVar1)) {
      uVar18 = in_r7;
    }
  }
  else if (((uint)a >> 0x10 & 0x7fff) == 0) {
    if ((in_r8 == 0 && in_r6 == 0) && (in_r7 == 0 && ((uint)a & 0xffff) == 0)) {
      uVar12 = 0;
      uVar18 = 0;
      uVar16 = 0;
    }
    else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
      uVar11 = (ZEXT48(a) & 0xffff) << 0x10 | (in_r6 & 0xffffffff) >> 0x10;
      if (uVar11 == 0) {
        uVar11 = LZCOUNT((uint)((in_r6 & 0xffffffff) << 0x10) | (uint)(in_r7 >> 0x10) & 0xffff) +
                 0x20;
      }
      else {
        uVar11 = LZCOUNT((int)uVar11);
      }
      uVar16 = (in_r7 & 0xffff) << 0x10 | (in_r8 & 0xffffffff) >> 0x10;
      if (uVar16 == 0) {
        lVar17 = LZCOUNT((int)((in_r8 & 0xffffffff) << 0x10)) + 0x20;
      }
      else {
        lVar17 = LZCOUNT((int)uVar16);
      }
      if (((in_r7 | in_r6) & 0xffffffff) >> 0x10 == 0 && ((in_r6 | ZEXT48(a)) & 0xffff) == 0) {
        uVar11 = lVar17 + 0x40;
      }
                    /* Unresolved local var: bool is_shl@[???] */
      uVar15 = (uint)(uVar11 + 1 >> 3) & 0xc;
      uVar22 = (uint)(uVar11 + 1) & 0x1f;
      uVar25 = 0x20 - uVar22;
      bVar1 = (uVar11 & 0x7f) < 0x6f;
      uVar21 = *(uint *)((int)local_60 + uVar15 + 4);
      uVar3 = *(uint *)((int)local_60 + uVar15 + 8);
      if (bVar1) {
        uVar23 = uVar21 << uVar22 | uVar3 >> (uVar25 & 0x3f);
      }
      else {
        uVar23 = 0;
      }
      uVar4 = *(uint *)((int)local_60 + uVar15 + 0xc);
      if (bVar1) {
        uVar18 = (ulonglong)(uVar3 << uVar22 | uVar4 >> (uVar25 & 0x3f));
        uVar21 = *(int *)((int)local_60 + uVar15) << uVar22 | uVar21 >> (uVar25 & 0x3f);
        uVar16 = (ulonglong)(uVar4 << uVar22);
      }
      else {
        uVar18 = 0;
        uVar21 = 0;
        uVar16 = 0;
      }
      uVar12 = -uVar11 - 0x3ffe;
      uVar11 = (ulonglong)uVar23;
      pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((uint)a & 0x80000000 | uVar21 & 0xffff | 0x3ffe0000);
    }
  }
  else {
    uVar12 = ((ulonglong)((uint)a >> 0x10) & 0x7fff) - 0x3ffe;
    uVar18 = in_r7;
    uVar16 = in_r8;
    pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)a & 0x8000ffff | 0x3ffe0000);
  }
  lVar17 = 0x72;
  if ((uVar12 & 0xffffffff) != (uVar26 & 0xffff) << 3) {
    lVar17 = 0x71;
  }
  uVar12 = uVar12 - lVar17;
  uVar24 = uVar12 & ~(longlong)((int)uVar12 >> 0x1f);
  if (0 < (longlong)uVar12) {
    local_38 = (undefined4)uVar18;
    local_3c = (undefined4)uVar11;
    local_34 = (undefined4)uVar16;
    local_40 = pcVar19;
    ldexp__func_39((f128 *)&local_30,(i32)&local_40);
    in_r6 = (ulonglong)local_2c;
    in_r8 = (ulonglong)local_24;
    in_r7 = (ulonglong)local_28;
    a = local_30;
  }
  uVar21 = (uint)in_r8;
  pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
  piVar13 = __fixtfti((i128 *)a,pcVar19);
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
  uVar11 = (uVar24 & 0xffffffff) >> 5;
  uVar10 = uVar10 + ~uVar11;
  iVar5 = (int)((int)piVar13 << 0xe | (uint)piVar13 >> 0x12) >> 0x1f;
  uVar16 = (uVar24 & 0xffffffff) >> 3 & 0x1ffffffc;
  if (uVar10 != 0) {
    lVar17 = ZEXT48(r) - 4;
    lVar9 = ((((uVar26 & 0xfffc) - uVar16) - 8 & 0xffffffff) >> 2) + 1;
    do {
      lVar17 = lVar17 + 4;
      *(int *)lVar17 = iVar5;
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
  }
  uVar3 = (uint)uVar24;
  *(int *)(r + (int)((uVar10 & 0xffffffff) << 2)) = iVar5 << (uVar3 & 0x1f);
  if (uVar11 != 0) {
    lVar9 = ((uVar16 - 4 & 0xffffffff) >> 2) + 1;
    lVar17 = ((uVar26 & 0xfffc) - uVar16) + ZEXT48(r) + -4;
    do {
      lVar17 = lVar17 + 4;
      *(undefined4 *)lVar17 = 0;
      lVar9 = lVar9 + -1;
    } while (lVar9 != 0);
  }
  puVar20 = (u8 *)0x1;
  if ((uVar26 & 0xffff) != 0) {
    puVar20 = r;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u120 write_value@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
  uVar10 = uVar24 & 7;
  iVar6 = (int)uVar10;
  uVar22 = ((uint)piVar13 & 0x3ffff) << iVar6 | (uint)pcVar19 >> (0x20U - iVar6 & 0x3f);
  uVar15 = (int)in_r7 << iVar6 | uVar21 >> (0x20U - iVar6 & 0x3f);
  iVar8 = (int)(uVar10 + 0x79 >> 3);
  pbVar7 = puVar20 + ((int)(uVar26 & 0xffff) - ((int)((uVar24 & 0xffffffff) >> 3) + iVar8));
  bVar2 = pbVar7[iVar8 + -1];
  uVar25 = (int)pcVar19 << iVar6 | (uint)((in_r7 & 0xffffffff) >> 1) >> (~(uVar3 & 7) & 0x1f);
  iVar5 = uVar21 << iVar6;
  if (uVar10 != 6) {
    if (uVar10 == 7) {
                    /* Unresolved local var: u7 tail_len@[???] */
      *pbVar7 = *pbVar7 & 0xfe | (byte)(((uint)piVar13 & 0x3ffff) >> 0x11);
    }
    else {
                    /* Unresolved local var: u8 tail@[???] */
      uVar22 = ((uint)*pbVar7 & -2 << (uVar3 + 1 & 7)) << 0x10 | uVar22;
    }
  }
  pbVar7[iVar8 + -0xb] = (byte)(uVar25 >> 0x10);
  pbVar7[iVar8 + -0xf] = (byte)(uVar22 >> 0x10);
  pbVar7[iVar8 + -0xd] = (byte)uVar22;
  pbVar7[iVar8 + -5] = (byte)uVar15;
  pbVar7[iVar8 + -0xe] = (byte)(uVar22 >> 8);
  pbVar7[iVar8 + -10] = (byte)(uVar25 >> 8);
  pbVar7[iVar8 + -0xc] = (byte)(uVar25 >> 0x18);
  pbVar7[iVar8 + -9] = (byte)uVar25;
  pbVar7[iVar8 + -7] = (byte)(uVar15 >> 0x10);
  pbVar7[iVar8 + -6] = (byte)(uVar15 >> 8);
  pbVar7[iVar8 + -4] = (byte)((uint)iVar5 >> 0x18);
  pbVar7[iVar8 + -3] = (byte)((uint)iVar5 >> 0x10);
  pbVar7[iVar8 + -2] = (byte)((uint)iVar5 >> 8);
  pbVar7[iVar8 + -8] = (byte)(uVar15 >> 0x18);
  pbVar7[iVar8 + -1] = (byte)iVar5 | bVar2 & ~(byte)(-1 << iVar6);
  return;
}

