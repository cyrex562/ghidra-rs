
void __sqrtx(compiler_rt_f80__struct_2_Abi x)

{
  ushort uVar1;
  longlong lVar2;
  longlong lVar3;
  bool bVar4;
  bool bVar5;
  compiler_rt_f80__struct_2_Abi b;
  compiler_rt_f80__struct_2_Abi b_00;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint *puVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  compiler_rt_f80__struct_2_Abi a;
  compiler_rt_f80__struct_2_Abi a_00;
  ushort in_stack_00000010;
  undefined4 in_stack_ffffff50;
  undefined4 in_stack_ffffff54;
  undefined2 in_stack_ffffff58;
  undefined4 local_80;
  undefined4 local_7c;
  uint local_78;
  uint local_74;
  ushort local_70;
  uint local_68;
  uint local_64;
  uint local_60;
  undefined4 local_5c;
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  local_54 = x._12_4_;
  local_58 = x._8_4_;
  puVar11 = (uint *)x.mantissa;
  uVar10 = (uint)in_stack_00000010;
                    /* Unresolved local var: u80 ix@[???]
                       Unresolved local var: u80 top@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u80 m@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} r@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} s@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} d@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} u@[???]
                       Unresolved local var: u80 d1@[???]
                       Unresolved local var: u80 d2@[???]
                       Unresolved local var: f80 y@[???] */
  local_80 = CONCAT22(local_80._2_2_,in_stack_00000010);
  if ((uVar10 - 0x7fff & 0xfffe) >> 1 < 0x4001) {
    if (((local_58 == 0 && (uVar10 ^ 0x8000) == 0) && local_54 == 0) ||
       ((local_58 == 0 && uVar10 == 0) && local_54 == 0)) goto LAB_000410ec;
    if ((local_58 == 0 && (uVar10 ^ 0x7fff) == 0) && (local_54 ^ 0x80000000) == 0)
    goto LAB_000410ec;
    bVar5 = -1 < (int)local_54;
    if ((local_54 ^ 0x80000000) == 0) {
      bVar5 = local_58 == 0;
    }
    bVar4 = uVar10 < 0x7fff;
    if ((uVar10 ^ 0x7fff) == 0) {
      bVar4 = bVar5;
    }
    if (!bVar4) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = (ushort)(uVar10 ^ 0x8000);
      puVar15 = &local_58;
      local_48 = local_58;
      local_44 = local_54;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(puVar15,&local_38)),
              (f80)CONCAT28(in_stack_ffffff58,CONCAT44(in_stack_ffffff54,in_stack_ffffff50)));
      a.mantissa._0_4_ = &local_78;
      local_64 = local_34;
      local_68 = local_38;
      local_60 = CONCAT22(local_60._2_2_,local_30);
      a._12_4_ = local_34;
      a._8_4_ = local_38;
      b.mantissa._4_4_ = local_5c;
      b.mantissa._0_4_ = local_60;
      b._8_8_ = 0;
      a.mantissa._4_4_ = puVar15;
      __divxf3(a,b);
      local_54 = local_74;
      local_58 = local_78;
      in_stack_00000010 = local_70;
      goto LAB_000410ec;
    }
    in_stack_ffffff58 = 0;
    a_00.mantissa._0_4_ = &local_68;
    b_00.mantissa._4_4_ = local_7c;
    b_00.mantissa._0_4_ = local_80;
    b_00._8_4_ = 0;
    b_00._12_4_ = 0x80000000;
    a_00.mantissa._4_4_ = local_80;
    a_00._8_8_ = x._8_8_;
    __mulxf3(a_00,b_00);
    uVar10 = (local_60 & 0xffff) - 0x3f;
    local_54 = local_64;
    local_58 = local_68;
    in_stack_ffffff50 = local_80;
    in_stack_ffffff54 = local_7c;
  }
  uVar7 = uVar10 & 1;
  uVar9 = (local_54 & 0x7fffffff) >> 0x19;
  uVar20 = local_54 >> 0x11;
  if (uVar7 == 0) {
    uVar20 = local_54 >> 0x10;
  }
  uVar19 = uVar9 | 0x40;
  uVar12 = local_54 << 0xf | local_58 >> 0x11;
  if (uVar7 == 0) {
    uVar19 = uVar9;
    uVar12 = local_54 << 0x10 | local_58 >> 0x10;
  }
  uVar18 = uVar12 >> 0x10 | uVar20 << 0x10;
  uVar1 = *(ushort *)(__anon_973085890 + uVar19 * 2);
  uVar9 = local_58 << 0xf;
  if (uVar7 == 0) {
    uVar9 = local_58 << 0x10;
  }
  uVar8 = uVar9 >> 0x10 | uVar12 << 0x10;
  uVar16 = (int)((ulonglong)uVar1 * 0x10000 *
                 (ulonglong)
                 (0xc0000000 -
                 (int)(((ulonglong)uVar18 * (ulonglong)uVar1 * 0x10000 >> 0x20) *
                       (ulonglong)uVar1 * 0x10000 >> 0x20)) >> 0x20) << 1;
  uVar6 = (ulonglong)uVar16 * (ulonglong)uVar18 + ((ulonglong)uVar16 * (ulonglong)uVar8 >> 0x20);
  uVar18 = (uint)(uVar6 >> 0x20);
  uVar7 = (uint)((ulonglong)uVar18 * (ulonglong)uVar16);
  uVar21 = uVar7 + (int)((uVar6 & 0xffffffff) * (ulonglong)uVar16 >> 0x20);
  uVar19 = -uVar21;
  uVar21 = 0xc0000000 -
           ((int)((ulonglong)uVar18 * (ulonglong)uVar16 >> 0x20) + (uint)(uVar21 < uVar7) +
           (uint)(uVar21 != 0));
  lVar3 = (ulonglong)uVar18 * (ulonglong)uVar19 + ((uVar6 & 0xffffffff) * (ulonglong)uVar19 >> 0x20)
  ;
  lVar2 = (ulonglong)uVar21 * (ulonglong)uVar16 + ((ulonglong)uVar19 * (ulonglong)uVar16 >> 0x20);
  uVar7 = (uint)lVar2;
  uVar19 = (uint)(lVar3 + (uVar6 & 0xffffffff) * (ulonglong)uVar21 >> 0x20);
  lVar3 = (ulonglong)uVar18 * (ulonglong)uVar21 +
          (ulonglong)CONCAT14(uVar19 < (uint)((ulonglong)lVar3 >> 0x20),uVar19);
  uVar18 = (uint)lVar3;
  uVar21 = uVar18 * 2;
  uVar19 = uVar7 * 2;
  uVar16 = (int)((ulonglong)lVar2 >> 0x20) * 2 | uVar7 >> 0x1f;
  uVar18 = (int)((ulonglong)lVar3 >> 0x20) * 2 | uVar18 >> 0x1f;
  lVar2 = (ulonglong)uVar18 * (ulonglong)uVar16;
  uVar7 = (uint)lVar2;
  lVar3 = (ulonglong)uVar18 * (ulonglong)uVar19 + ((ulonglong)uVar21 * (ulonglong)uVar19 >> 0x20);
  uVar18 = (uint)(lVar3 + (ulonglong)uVar21 * (ulonglong)uVar16 >> 0x20);
  uVar21 = uVar7 + uVar18;
  uVar18 = 0xc0000000 -
           ((int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar18 < (uint)((ulonglong)lVar3 >> 0x20)) +
            (uint)(uVar21 < uVar7) + (uint)(uVar21 != 0));
  lVar2 = (ulonglong)uVar16 * (ulonglong)uVar18;
  uVar7 = (uint)lVar2;
  lVar3 = (ulonglong)uVar16 * (ulonglong)-uVar21 + ((ulonglong)uVar19 * (ulonglong)-uVar21 >> 0x20);
  uVar19 = (uint)(lVar3 + (ulonglong)uVar19 * (ulonglong)uVar18 >> 0x20);
  uVar18 = uVar7 + uVar19;
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar22 = uVar18 * 0x20000;
  uVar19 = (int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar19 < (uint)((ulonglong)lVar3 >> 0x20)) +
           (uint)(uVar18 < uVar7);
  uVar17 = (uVar18 & 0x7fffffff) >> 0x17 | (uVar19 * 2 | uVar18 >> 0x1f) << 8;
  uVar26 = uVar12 >> 8 | uVar20 << 0x18;
  uVar20 = uVar20 >> 8;
  uVar7 = (uVar18 & 0x7fffff) >> 0xf;
  uVar13 = (uVar19 & 0x7fffffff) >> 0x17;
  uVar19 = (uint)((ulonglong)uVar22 * (ulonglong)uVar20);
  uVar18 = (uint)((ulonglong)uVar7 * (ulonglong)uVar26);
  lVar2 = (ulonglong)uVar17 * (ulonglong)(uVar12 & 0xff);
  uVar16 = (uint)lVar2;
  uVar21 = (uint)((ulonglong)uVar13 * (ulonglong)uVar9);
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???] */
  uVar23 = (uint)((ulonglong)uVar17 * (ulonglong)uVar20);
  uVar29 = (uint)((ulonglong)uVar13 * (ulonglong)uVar26);
  uVar27 = uVar18 + (int)((ulonglong)uVar22 * (ulonglong)uVar26 >> 0x20);
  uVar28 = uVar19 + uVar27;
  uVar24 = uVar21 + (int)((ulonglong)uVar17 * (ulonglong)uVar9 >> 0x20);
  uVar25 = uVar16 + uVar24;
  uVar30 = uVar7 * uVar20 +
           (int)((ulonglong)uVar7 * (ulonglong)uVar26 >> 0x20) + (uint)(uVar27 < uVar18) +
           (int)((ulonglong)uVar22 * (ulonglong)uVar20 >> 0x20) + (uint)(uVar28 < uVar19);
  uVar27 = uVar29 + (int)((ulonglong)uVar17 * (ulonglong)uVar26 >> 0x20);
  uVar12 = uVar13 * (uVar12 & 0xff) +
           (int)((ulonglong)uVar13 * (ulonglong)uVar9 >> 0x20) + (uint)(uVar24 < uVar21) +
           (int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar25 < uVar16);
  uVar16 = uVar25 >> 8 | uVar12 * 0x1000000;
  uVar24 = uVar23 + uVar27;
  uVar19 = (uVar12 & 0xff00) >> 8;
  uVar31 = uVar16 + (int)((ulonglong)uVar17 * (ulonglong)uVar26);
  uVar18 = uVar31 + (uVar28 >> 8 | uVar30 * 0x1000000);
  uVar21 = (uint)(uVar31 < uVar16);
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar25 = uVar19 + uVar24 + uVar21;
  uVar16 = uVar25 + ((uVar30 & 0xff00) >> 8) + (uint)(uVar18 < uVar31);
  uVar12 = (uint)(uVar16 < uVar25);
  if (uVar16 == uVar25) {
    uVar12 = (uint)(uVar18 < uVar31);
  }
  uVar28 = (uint)(uVar25 < uVar19);
  if (uVar25 == uVar19) {
    uVar28 = uVar21;
  }
  uVar12 = uVar13 * uVar20 +
           (int)((ulonglong)uVar13 * (ulonglong)uVar26 >> 0x20) + (uint)(uVar27 < uVar29) +
           (int)((ulonglong)uVar17 * (ulonglong)uVar20 >> 0x20) + (uint)(uVar24 < uVar23) + uVar28 +
           uVar12;
  uVar28 = uVar16 >> 8 | uVar12 * 0x1000000;
  uVar25 = (uVar12 & 0xff00) >> 8;
  uVar20 = (uint)((ulonglong)uVar28 * (ulonglong)uVar7);
  uVar12 = (uint)((ulonglong)uVar25 * (ulonglong)uVar22);
  uVar16 = uVar16 & 0xff;
  uVar19 = (uint)((ulonglong)uVar16 * (ulonglong)uVar17);
  uVar21 = (uint)((ulonglong)uVar18 * (ulonglong)uVar13);
  uVar23 = (uint)((ulonglong)uVar28 * (ulonglong)uVar13);
  uVar29 = (uint)((ulonglong)uVar28 * (ulonglong)uVar17);
  uVar24 = (uint)((ulonglong)uVar25 * (ulonglong)uVar17);
  uVar26 = uVar12 + (int)((ulonglong)uVar28 * (ulonglong)uVar22 >> 0x20);
  uVar27 = uVar20 + uVar26;
  uVar30 = uVar19 + (int)((ulonglong)uVar18 * (ulonglong)uVar17 >> 0x20);
  uVar31 = uVar21 + uVar30;
  uVar20 = uVar25 * uVar7 +
           (int)((ulonglong)uVar25 * (ulonglong)uVar22 >> 0x20) + (uint)(uVar26 < uVar12) +
           (int)((ulonglong)uVar28 * (ulonglong)uVar7 >> 0x20) + (uint)(uVar27 < uVar20);
  uVar26 = uVar24 + (int)((ulonglong)uVar28 * (ulonglong)uVar17 >> 0x20);
  uVar32 = uVar23 + uVar26;
  uVar7 = uVar16 * uVar13 +
          (int)((ulonglong)uVar16 * (ulonglong)uVar17 >> 0x20) + (uint)(uVar30 < uVar19) +
          (int)((ulonglong)uVar18 * (ulonglong)uVar13 >> 0x20) + (uint)(uVar31 < uVar21);
  uVar21 = uVar29 + (uVar27 >> 8 | uVar20 * 0x1000000);
  uVar22 = uVar21 + (uVar31 >> 8 | uVar7 * 0x1000000);
  uVar29 = (uint)(uVar21 < uVar29);
                    /* Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar12 = uVar32 + ((uVar20 & 0xff00) >> 8) + uVar29;
  lVar2 = (ulonglong)-uVar22 * (ulonglong)uVar25;
  uVar20 = (uint)lVar2;
  uVar19 = uVar12 + ((uVar7 & 0xff00) >> 8) + (uint)(uVar22 < uVar21);
  uVar7 = (uint)(uVar19 < uVar12);
  if (uVar19 == uVar12) {
    uVar7 = (uint)(uVar22 < uVar21);
  }
  uVar21 = (uint)(uVar12 < uVar32);
  if (uVar12 == uVar32) {
    uVar21 = uVar29;
  }
  uVar12 = (uint)(uVar19 != 0);
  if (uVar19 == 0) {
    uVar12 = (uint)(uVar22 != 0);
  }
  uVar19 = -(uVar19 + (uVar22 != 0));
  iVar14 = uVar25 * uVar13 +
           (int)((ulonglong)uVar25 * (ulonglong)uVar17 >> 0x20) + (uint)(uVar26 < uVar24) +
           (int)((ulonglong)uVar28 * (ulonglong)uVar13 >> 0x20) + (uint)(uVar32 < uVar23) + uVar21 +
           uVar7 + uVar12;
  uVar26 = uVar19 & 0xff;
  uVar24 = uVar19 >> 8 | iVar14 * -0x1000000;
  uVar32 = (-iVar14 - 0x4000U & 0xff00) >> 8;
  uVar7 = (uint)((ulonglong)uVar24 * (ulonglong)uVar16);
  uVar12 = (uint)((ulonglong)uVar32 * (ulonglong)uVar18);
  uVar19 = (uint)((ulonglong)uVar32 * (ulonglong)uVar28);
  uVar21 = (uint)((ulonglong)uVar24 * (ulonglong)uVar28);
  lVar3 = (ulonglong)uVar26 * (ulonglong)uVar28;
  uVar23 = (uint)lVar3;
  uVar29 = (uint)((ulonglong)uVar24 * (ulonglong)uVar25);
  uVar27 = uVar12 + (int)((ulonglong)uVar24 * (ulonglong)uVar18 >> 0x20);
  uVar30 = uVar7 + uVar27;
  uVar31 = uVar19 + (int)((ulonglong)uVar24 * (ulonglong)uVar28 >> 0x20);
  uVar17 = uVar23 + (int)((ulonglong)-uVar22 * (ulonglong)uVar28 >> 0x20);
  uVar22 = uVar20 + uVar17;
  uVar13 = uVar29 + uVar31;
  uVar7 = uVar32 * uVar16 +
          (int)((ulonglong)uVar32 * (ulonglong)uVar18 >> 0x20) + (uint)(uVar27 < uVar12) +
          (int)((ulonglong)uVar24 * (ulonglong)uVar16 >> 0x20) + (uint)(uVar30 < uVar7);
  uVar20 = uVar26 * uVar25 +
           (int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar17 < uVar23) +
           (int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar22 < uVar20);
  uVar23 = uVar21 + (uVar30 >> 8 | uVar7 * 0x1000000);
  uVar18 = uVar23 + (uVar22 >> 8 | uVar20 * 0x1000000);
  uVar21 = (uint)(uVar23 < uVar21);
  uVar7 = uVar13 + ((uVar7 & 0xff00) >> 8) + uVar21;
  uVar16 = (uint)(uVar18 - 4 < uVar18);
  uVar12 = uVar7 + ((uVar20 & 0xff00) >> 8) + (uint)(uVar18 < uVar23);
  uVar17 = (uVar12 + uVar16) - 1;
  uVar20 = (uint)(uVar17 < uVar12);
  if (uVar17 == uVar12) {
    uVar20 = uVar16;
  }
  uVar16 = (uint)(uVar12 < uVar7);
  if (uVar12 == uVar7) {
    uVar16 = (uint)(uVar18 < uVar23);
  }
  uVar12 = (uint)(uVar7 < uVar13);
  if (uVar7 == uVar13) {
    uVar12 = uVar21;
  }
  uVar20 = (uVar32 * uVar25 +
            (int)((ulonglong)uVar32 * (ulonglong)uVar28 >> 0x20) + (uint)(uVar31 < uVar19) +
            (int)((ulonglong)uVar24 * (ulonglong)uVar25 >> 0x20) + (uint)(uVar13 < uVar29) + uVar12
            + uVar16 + uVar20) - 1;
  uVar7 = uVar20 & 0xffff;
  uVar13 = uVar7 >> 0xe;
  uVar16 = uVar17 >> 0x16 | uVar7 << 10;
  local_58 = uVar18 - 4 >> 0xe | uVar17 * 0x40000;
  uVar19 = uVar17 >> 0xe | uVar20 * 0x40000;
  lVar2 = (ulonglong)local_58 * (ulonglong)uVar16;
  uVar20 = (uint)lVar2;
  uVar12 = uVar17 >> 0xe & 0xff;
  uVar22 = uVar19 + uVar9 * -0x10000;
  uVar7 = (uint)((ulonglong)uVar12 * (ulonglong)local_58);
  local_50 = (short)(uVar10 >> 1) +
             (ushort)(uVar10 * -0x80000000 + 0x80000000 < uVar10 * -0x80000000) + 0x1fff;
  uVar18 = local_58 + (int)((ulonglong)local_58 * (ulonglong)local_58);
  uVar24 = uVar22 + uVar20 * 0x200;
  uVar21 = uVar7 + (int)((ulonglong)local_58 * (ulonglong)local_58 >> 0x20);
  uVar23 = (uint)(uVar18 < local_58);
  uVar18 = local_58 + uVar18;
  uVar17 = uVar7 + uVar21;
  uVar29 = uVar24 + uVar17 + uVar23;
  uVar10 = (uint)(uVar29 < uVar24);
  if (uVar29 == uVar24) {
    uVar10 = uVar23;
  }
  uVar23 = uVar19 + uVar29 + (uint)(uVar18 < local_58);
  uVar10 = ((uVar13 - uVar8) - (uint)(uVar19 < uVar9 * 0x10000)) +
           (uVar20 >> 0x17 | (uVar19 * uVar16 + (int)((ulonglong)lVar2 >> 0x20)) * 0x200) +
           (uint)(uVar24 < uVar22) +
           uVar12 * uVar12 +
           (int)((ulonglong)uVar12 * (ulonglong)local_58 >> 0x20) * 2 + (uint)(uVar21 < uVar7) +
           (uint)(uVar17 < uVar7) + uVar10;
  uVar9 = (uint)(uVar23 < uVar19);
  if (uVar23 == uVar19) {
    uVar9 = (uint)(uVar18 < local_58);
  }
  uVar20 = (uVar10 & 0xffff) >> 0xf;
  local_58 = uVar20 + local_58;
  iVar14 = uVar23 + (uVar18 == 0xffffffff);
  uVar9 = uVar13 + uVar10 + uVar9 + (uint)(uVar18 == 0xffffffff && iVar14 == 0);
  local_54 = uVar19 + (local_58 < uVar20) | 0x80000000;
  in_stack_00000010 = local_50;
  if ((uVar18 != 0xffffffff || iVar14 != 0) || (uVar9 & 0xffff) != 0) {
                    /* Unresolved local var: u80 tiny@[???]
                       Unresolved local var: f80 t@[???] */
    local_44 = 0x80000000;
    local_40 = ((ushort)uVar9 ^ (ushort)uVar10) & 0x8000 | 1;
    local_48 = 0;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(in_stack_ffffff58,CONCAT44(in_stack_ffffff54,in_stack_ffffff50)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_54 = local_34;
    local_58 = local_38;
    in_stack_00000010 = local_30;
  }
LAB_000410ec:
  puVar11[1] = local_54;
  *puVar11 = local_58;
  *(ushort *)(puVar11 + 2) = in_stack_00000010;
  return;
}

