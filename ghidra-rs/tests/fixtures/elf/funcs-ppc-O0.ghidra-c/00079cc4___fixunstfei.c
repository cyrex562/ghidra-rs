
void __fixunstfei(u8 *r,usize bits,compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  ulonglong uVar4;
  u128 *puVar5;
  u32 uVar6;
  ulonglong uVar7;
  undefined4 uVar8;
  uint uVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r6;
  ulonglong in_r7;
  uint uVar10;
  uint in__r8;
  longlong lVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  u64 uVar15;
  uint local_30 [2];
  undefined4 local_28;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_20;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_1c;
  uint local_18;
  uint local_14;
  
  uVar8 = (undefined4)in_r7;
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar4 = 1;
  }
  else {
    uVar4 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar4) {
      uVar4 = 8;
    }
  }
  uVar4 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar4 & -uVar4;
  uVar7 = (uVar4 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f128) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???] */
  if ((uint)uVar7 < 2) {
    if (uVar7 == 0) {
      return;
    }
    if (uVar7 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
      uVar6 = __fixunstfsi(a);
      *(u32 *)r = uVar6;
      return;
    }
  }
  else {
    if ((uint)uVar7 == 2) {
      uVar15 = __fixunstfdi(a);
      *(int *)(r + 4) = (int)uVar15;
      *(int *)r = (int)(uVar15 >> 0x20);
      return;
    }
    if (uVar7 == 3) {
      __fixunstfti((u128 *)a,in__r6);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)r = in__r6;
      *(undefined4 *)(r + 4) = uVar8;
      *(uint *)(r + 8) = in__r8;
      return;
    }
    if (uVar7 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      puVar5 = __fixunstfti((u128 *)a,in__r6);
      *(u128 **)r = puVar5;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)(r + 4) = in__r6;
      *(undefined4 *)(r + 8) = uVar8;
      *(uint *)(r + 0xc) = in__r8;
      return;
    }
  }
  uVar4 = uVar4 & 0xffff;
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???] */
  uVar7 = 0;
  if ((((uint)a >> 0x10) - 1 & 0x7fff) < 0x7ffe) {
    uVar7 = (ulonglong)((uint)a >> 0x10) & 0x7fff;
    bVar1 = uVar7 < 0x4070;
    if (bVar1) {
      uVar7 = 0x406f;
    }
    uVar7 = uVar7 - 0x8000406f & 0x7fffffff;
    if (!bVar1) {
      local_30[0] = (uint)a & 0x8000ffff | 0x3ffe0000;
      local_28 = uVar8;
      ldexp__func_39((f128 *)&local_20,(i32)local_30);
      in_r7 = (ulonglong)local_18;
      a = local_20;
      in__r6 = local_1c;
      in__r8 = local_14;
    }
  }
  puVar5 = __fixunstfti((u128 *)a,in__r6);
  if (uVar4 == 0) {
    r = (u8 *)0x1;
  }
  else {
    lVar11 = ZEXT48(r) - 4;
    do {
      *(undefined4 *)(lVar11 + 4) = 0;
      uVar14 = lVar11 + 8;
      lVar11 = lVar11 + 4;
    } while ((uVar14 & 0xffffffff) != (ZEXT48(r) + uVar4 & 0xffffffff));
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg28(r28): 0; DW_OP_stack_value]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u120 write_value@[???]
                       Unresolved local var: u8 head@[???] */
  uVar13 = (uint)uVar7 & 7;
  iVar3 = (int)uVar4 - (int)(uVar7 >> 3);
  uVar12 = ((uint)puVar5 & 0x1ffff) << uVar13 | (uint)in__r6 >> (0x20 - uVar13 & 0x3f);
  uVar9 = (int)in_r7 << uVar13 | in__r8 >> (0x20 - uVar13 & 0x3f);
  iVar2 = in__r8 << uVar13;
  uVar10 = (int)in__r6 << uVar13 | (uint)((in_r7 & 0xffffffff) >> 1) >> (~((uint)uVar7 & 7) & 0x1f);
  if ((~uVar7 & 7) != 0) {
                    /* Unresolved local var: u8 tail@[???] */
    uVar12 = ((uint)r[iVar3 + -0xf] & -2 << uVar13) << 0x10 | uVar12;
  }
  r[iVar3 + -0xf] = (u8)(uVar12 >> 0x10);
  r[iVar3 + -0xe] = (u8)(uVar12 >> 8);
  r[iVar3 + -0xc] = (u8)(uVar10 >> 0x18);
  r[iVar3 + -0xb] = (u8)(uVar10 >> 0x10);
  r[iVar3 + -10] = (u8)(uVar10 >> 8);
  r[iVar3 + -5] = (u8)uVar9;
  r[iVar3 + -8] = (u8)(uVar9 >> 0x18);
  r[iVar3 + -6] = (u8)(uVar9 >> 8);
  r[iVar3 + -4] = (u8)((uint)iVar2 >> 0x18);
  r[iVar3 + -3] = (u8)((uint)iVar2 >> 0x10);
  r[iVar3 + -0xd] = (u8)uVar12;
  r[iVar3 + -9] = (u8)uVar10;
  r[iVar3 + -7] = (u8)(uVar9 >> 0x10);
  r[iVar3 + -2] = (u8)((uint)iVar2 >> 8);
  r[iVar3 + -1] = (byte)iVar2 | r[iVar3 + -1] & ~(byte)(-1 << uVar13);
  return;
}

