
void __fixxfei(u8 *r,usize bits,compiler_rt_f80__struct_2_Abi *a)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  i128 *piVar5;
  i32 iVar6;
  ulonglong uVar4;
  longlong lVar7;
  ulonglong uVar8;
  compiler_rt_f80__struct_2_Abi *pcVar9;
  uint uVar10;
  undefined4 in_register_00000028;
  undefined4 uVar12;
  ulonglong uVar11;
  ulonglong in_r6;
  ulonglong in_r7;
  u8 *puVar13;
  uint uVar14;
  u8 uVar15;
  ulonglong uVar16;
  int iVar17;
  ulonglong uVar18;
  uint in__r12;
  longlong lVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  i64 iVar22;
  undefined4 local_38;
  undefined4 local_34;
  undefined2 local_30;
  uint local_28;
  uint local_24;
  ushort local_20;
  byte local_1e;
  
  uVar12 = (undefined4)in_r7;
  uVar11 = CONCAT44(in_register_00000028,a);
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar3 = 1;
  }
  else {
    uVar3 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar3) {
      uVar3 = 8;
    }
  }
  uVar21 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar3 & -uVar3;
  uVar3 = (uVar21 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f80) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???] */
  pcVar9 = (compiler_rt_f80__struct_2_Abi *)in_r6;
  if ((uint)uVar3 < 2) {
    if (uVar3 == 0) {
      return;
    }
    if (uVar3 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
      iVar6 = __fixxfsi(a);
      *(i32 *)r = iVar6;
      return;
    }
  }
  else {
    if ((uint)uVar3 == 2) {
      iVar22 = __fixxfdi(a);
      *(int *)(r + 4) = (int)iVar22;
      *(int *)r = (int)((ulonglong)iVar22 >> 0x20);
      return;
    }
    if (uVar3 == 3) {
      uVar11 = in_r6;
      __fixxfti((i128 *)a,pcVar9);
      *(int *)r = (int)in_r6;
      *(undefined4 *)(r + 4) = uVar12;
      *(int *)(r + 8) = (int)uVar11;
      return;
    }
    if (uVar3 == 4) {
      uVar11 = in_r6;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      piVar5 = __fixxfti((i128 *)a,pcVar9);
      *(i128 **)r = piVar5;
      *(int *)(r + 4) = (int)in_r6;
      *(undefined4 *)(r + 8) = uVar12;
      *(int *)(r + 0xc) = (int)uVar11;
      return;
    }
  }
                    /* Unresolved local var: u15 e@[???]
                       Unresolved local var: math.frexp.Frexp(f80) result@[???]
                       Unresolved local var: u64 m@[???] */
  uVar16 = in_r7 & 0x7fff;
  uVar4 = in_r6;
  uVar8 = uVar11;
  uVar18 = in_r7;
  if (uVar16 == 0x7fff) {
    uVar16 = 0;
  }
  else if (uVar16 == 0) {
    if (in_r6 == 0 && uVar11 == 0) {
      uVar16 = 0;
      uVar4 = 0;
      uVar8 = 0;
    }
    else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
      if (a == (compiler_rt_f80__struct_2_Abi *)0x0) {
        lVar7 = LZCOUNT(pcVar9) + 0x20;
      }
      else {
        lVar7 = LZCOUNT(a);
      }
      uVar1 = (uint)lVar7;
                    /* Unresolved local var: u7 abs_shift_amt@[???]
                       Unresolved local var: u6 casted_shift_amt@[???]
                       Unresolved local var: bool is_shl@[???] */
      uVar16 = -lVar7 - 0x3ffd;
      uVar4 = (ulonglong)(uint)((int)pcVar9 << (uVar1 & 0x3f));
      uVar8 = (ulonglong)
              ((int)a << (uVar1 & 0x3f) | (uint)pcVar9 >> (0x20 - uVar1 & 0x3f) |
              (int)pcVar9 << (uVar1 - 0x20 & 0x3f));
      uVar18 = in_r7 & 0xffff8000 | 0x3ffe;
    }
  }
  else {
    uVar16 = uVar16 - 0x3ffe;
    uVar18 = in_r7 & 0xffff8000 | 0x3ffe;
  }
  lVar7 = 0x41;
  if ((uVar16 & 0xffffffff) != (uVar21 & 0xffff) << 3) {
    lVar7 = 0x40;
  }
  uVar16 = uVar16 - lVar7;
  uVar20 = uVar16 & ~(longlong)((int)uVar16 >> 0x1f);
  if (0 < (longlong)uVar16) {
    local_38 = (undefined4)uVar8;
    local_34 = (undefined4)uVar4;
    local_30 = (undefined2)uVar18;
    ldexp__func_42((f80 *)&local_28,(i32)&local_38);
    in_r6 = (ulonglong)local_24;
    uVar11 = (ulonglong)local_28;
    in_r7 = (ulonglong)local_20;
    in__r12 = (uint)local_1e;
  }
  pcVar9 = (compiler_rt_f80__struct_2_Abi *)in_r6;
  __fixxfti((i128 *)uVar11,pcVar9);
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize exponent_limb@[???] */
  uVar11 = (uVar20 & 0xffffffff) >> 5;
  iVar17 = -((uint)pcVar9 & 1);
  uVar3 = uVar3 + ~uVar11;
  uVar16 = (uVar20 & 0xffffffff) >> 3 & 0x1ffffffc;
  if (uVar3 != 0) {
    lVar7 = ZEXT48(r) - 4;
    lVar19 = ((((uVar21 & 0xfffc) - uVar16) - 8 & 0xffffffff) >> 2) + 1;
    do {
      lVar7 = lVar7 + 4;
      *(int *)lVar7 = iVar17;
      lVar19 = lVar19 + -1;
    } while (lVar19 != 0);
  }
  uVar1 = (uint)uVar20;
  *(int *)(r + (int)((uVar3 & 0xffffffff) << 2)) = iVar17 << (uVar1 & 0x1f);
  if (uVar11 != 0) {
    lVar7 = ((uVar21 & 0xfffc) - uVar16) + ZEXT48(r) + -4;
    lVar19 = ((uVar16 - 4 & 0xffffffff) >> 2) + 1;
    do {
      lVar7 = lVar7 + 4;
      *(undefined4 *)lVar7 = 0;
      lVar19 = lVar19 + -1;
    } while (lVar19 != 0);
  }
  puVar13 = (u8 *)0x1;
  if ((uVar21 & 0xffff) != 0) {
    puVar13 = r;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg26(r26): 0; DW_OP_stack_value]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u72 write_value@[???]
                       Unresolved local var: u8 head@[???] */
  uVar10 = uVar1 & 7;
  iVar2 = (int)(uVar21 & 0xffff) - (int)((uVar20 & 0xffffffff) >> 3);
  uVar14 = (int)in_r7 << uVar10 | in__r12 >> (0x20 - uVar10 & 0x3f);
  uVar15 = (byte)(((uint)pcVar9 & 1) << uVar10) |
           (byte)((uint)((in_r7 & 0xffffffff) >> 1) >> (~(uVar1 & 7) & 0x1f));
  iVar17 = in__r12 << uVar10;
  if ((~uVar20 & 7) != 0) {
                    /* Unresolved local var: u8 tail@[???] */
    uVar15 = (byte)(-2 << uVar10) & puVar13[iVar2 + -9] | uVar15;
  }
  puVar13[iVar2 + -8] = (u8)(uVar14 >> 0x18);
  puVar13[iVar2 + -7] = (u8)(uVar14 >> 0x10);
  puVar13[iVar2 + -6] = (u8)(uVar14 >> 8);
  puVar13[iVar2 + -4] = (u8)((uint)iVar17 >> 0x18);
  puVar13[iVar2 + -3] = (u8)((uint)iVar17 >> 0x10);
  puVar13[iVar2 + -9] = uVar15;
  puVar13[iVar2 + -5] = (u8)uVar14;
  puVar13[iVar2 + -2] = (u8)((uint)iVar17 >> 8);
  puVar13[iVar2 + -1] = (byte)iVar17 | puVar13[iVar2 + -1] & ~(byte)(-1 << uVar10);
  return;
}

