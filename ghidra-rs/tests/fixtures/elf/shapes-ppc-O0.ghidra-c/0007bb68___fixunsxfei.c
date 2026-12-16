
void __fixunsxfei(u8 *r,usize bits,compiler_rt_f80__struct_2_Abi *a)

{
  bool bVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  byte *pbVar6;
  int iVar7;
  ulonglong uVar8;
  u128 *puVar9;
  u32 uVar10;
  ulonglong uVar11;
  undefined4 uVar12;
  int iVar13;
  compiler_rt_f80__struct_2_Abi *in__r6;
  compiler_rt_f80__struct_2_Abi *pcVar15;
  longlong lVar14;
  ulonglong in_r7;
  ulonglong uVar16;
  ulonglong uVar17;
  u64 uVar18;
  compiler_rt_f80__struct_2_Abi *local_38 [2];
  ushort local_30;
  compiler_rt_f80__struct_2_Abi *local_28 [10];
  
  uVar12 = (undefined4)in_r7;
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar8 = 1;
  }
  else {
    uVar8 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar8) {
      uVar8 = 8;
    }
  }
  uVar8 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar8 & -uVar8;
  uVar11 = (uVar8 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f80) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???] */
  if ((uint)uVar11 < 2) {
    if (uVar11 == 0) {
      return;
    }
    if (uVar11 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???] */
      uVar10 = __fixunsxfsi(a);
      *(u32 *)r = uVar10;
      return;
    }
  }
  else {
    if ((uint)uVar11 == 2) {
      uVar18 = __fixunsxfdi(a);
      *(int *)(r + 4) = (int)uVar18;
      *(int *)r = (int)(uVar18 >> 0x20);
      return;
    }
    if (uVar11 == 3) {
      pcVar15 = in__r6;
      __fixunsxfti((u128 *)a,in__r6);
      *(compiler_rt_f80__struct_2_Abi **)r = in__r6;
      *(undefined4 *)(r + 4) = uVar12;
      *(compiler_rt_f80__struct_2_Abi **)(r + 8) = pcVar15;
      return;
    }
    if (uVar11 == 4) {
      pcVar15 = in__r6;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      puVar9 = __fixunsxfti((u128 *)a,in__r6);
      *(u128 **)r = puVar9;
      *(compiler_rt_f80__struct_2_Abi **)(r + 4) = in__r6;
      *(undefined4 *)(r + 8) = uVar12;
      *(compiler_rt_f80__struct_2_Abi **)(r + 0xc) = pcVar15;
      return;
    }
  }
                    /* Unresolved local var: math.frexp.Frexp(f80) result@[???]
                       Unresolved local var: u64 m@[???]
                       Unresolved local var: u15 e@[???] */
  uVar8 = uVar8 & 0xffff;
  if ((in_r7 - 1 & 0x7fff) < 0x7ffe) {
    uVar11 = in_r7 & 0x7fff;
    bVar1 = uVar11 < 0x403f;
    if (bVar1) {
      uVar11 = 0x403e;
    }
    uVar17 = uVar11 - 0x3ffe;
    uVar11 = uVar11 - 0x8000403e;
    if (!bVar1) {
      local_30 = (ushort)in_r7 & 0x8000 | 0x3ffe;
      local_38[0] = a;
      ldexp__func_42((f80 *)local_28,(i32)local_38);
      a = local_28[0];
    }
  }
  else {
    uVar17 = 0;
    uVar11 = 0;
  }
  uVar18 = __fixunsxfdi(a);
  uVar4 = (uint)(uVar18 >> 0x20);
  uVar5 = (uint)uVar18;
  if (uVar8 == 0) {
    r = (u8 *)0x1;
  }
  else {
    lVar14 = ZEXT48(r) - 4;
    do {
      *(undefined4 *)(lVar14 + 4) = 0;
      uVar16 = lVar14 + 8;
      lVar14 = lVar14 + 4;
    } while ((uVar16 & 0xffffffff) != (ZEXT48(r) + uVar8 & 0xffffffff));
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg27(r27): +2147483584;
                       DW_OP_constu: 2147483647; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u64 write_value@[???] */
  uVar17 = uVar17 & 7;
  iVar7 = (int)(uVar17 + 0x47 >> 3);
  pbVar6 = r + ((int)uVar8 - (((uint)((uVar11 & 0xffffffff) >> 3) & 0xfffffff) + iVar7));
  bVar2 = pbVar6[iVar7 + -1];
  iVar13 = (int)uVar17;
  if (uVar17 != 0) {
                    /* Unresolved local var: u6 tail_len@[DW_OP_reg5(r5)] */
    uVar3 = -iVar13 & 0x3f;
    *pbVar6 = *pbVar6 & (byte)(-1 << iVar13) |
              (byte)(uVar5 >> uVar3) | (byte)(uVar4 << (0x20 - uVar3 & 0x3f)) |
              (byte)(uVar4 >> (uVar3 - 0x20 & 0x3f));
  }
  *(uint *)(pbVar6 + iVar7 + -4) = uVar5 << iVar13 | (uint)bVar2 & ~(-1 << iVar13);
  *(uint *)(pbVar6 + iVar7 + -8) = uVar4 << iVar13 | uVar5 >> (0x20U - iVar13 & 0x3f);
  return;
}

