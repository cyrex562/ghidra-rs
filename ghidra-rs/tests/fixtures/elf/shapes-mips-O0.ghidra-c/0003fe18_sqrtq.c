
void sqrtq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  ushort uVar1;
  longlong lVar2;
  bool bVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  undefined1 b [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  ulonglong uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint *puVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  undefined1 a [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint in_stack_ffffff60;
  uint in_stack_ffffff64;
  undefined4 in_stack_ffffff68;
  undefined4 in_stack_ffffff6c;
  uint local_68;
  uint local_64;
  uint local_60;
  uint local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  uint local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  local_54 = x.hi._4_4_;
  local_58 = (uint)x.hi;
  puVar13 = (uint *)x.lo;
                    /* Unresolved local var: u128 top@[???]
                       Unresolved local var: u128 ix@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} r@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} s@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} d@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} u@[???]
                       Unresolved local var: u128 m@[???]
                       Unresolved local var: u128 d1@[???]
                       Unresolved local var: u128 d2@[???]
                       Unresolved local var: f128 y@[???] */
  uVar11 = in_stack_00000014 >> 0x10;
  uVar14 = (uint)(uVar11 - 0x7fff < uVar11);
  uVar15 = uVar14 - 1;
  if (uVar15 != 0) {
    uVar14 = 0;
  }
  uVar15 = uVar15 ^ 0xffffffff;
  bVar3 = uVar15 != 0;
  if (uVar15 == 0) {
    bVar3 = uVar11 - 0x7fff < 0xffff8002;
  }
  if (uVar14 == 0) {
    uVar14 = (uint)bVar3;
  }
  if (uVar14 != 0) {
    if ((((local_58 == 0 && in_stack_00000010 == 0) &&
          (local_54 == 0 && in_stack_00000014 == 0x80000000)) ||
        ((local_58 == 0 && in_stack_00000010 == 0) && (local_54 == 0 && in_stack_00000014 == 0))) ||
       (uVar14 = in_stack_00000014 ^ 0x7fff0000,
       (local_58 == 0 && in_stack_00000010 == 0) && (local_54 == 0 && uVar14 == 0)))
    goto LAB_000406d8;
    if (local_54 == 0) {
      local_54 = local_58;
    }
    bVar3 = 0x7fff0000 < in_stack_00000014;
    if (uVar14 == 0) {
      bVar3 = in_stack_00000010 != 0;
    }
    if (in_stack_00000010 == 0 && uVar14 == 0) {
      bVar3 = local_54 != 0;
    }
    if (bVar3) {
      in_stack_00000014 = 0x7fff8000;
      in_stack_00000010 = 0;
      local_58 = 0;
      local_54 = 0;
      goto LAB_000406d8;
    }
    in_stack_ffffff68 = 0;
    a_00.lo._0_4_ = &local_68;
    in_stack_ffffff6c = 0;
    b_00.lo._4_4_ = in_stack_00000014;
    b_00.lo._0_4_ = in_stack_00000010;
    b_00.hi = 0;
    a_00.lo._4_4_ = in_stack_00000010;
    a_00.hi = x.hi;
    in_stack_ffffff60 = in_stack_00000010;
    in_stack_ffffff64 = in_stack_00000014;
    __multf3(a_00,b_00);
    uVar11 = (local_5c >> 0x10) - 0x70;
    local_58 = local_68;
    local_54 = local_64;
    in_stack_00000014 = local_5c;
    in_stack_00000010 = local_60;
  }
  uVar15 = uVar11 & 1;
  uVar14 = (in_stack_00000014 & 0x1ffff) << 0xe | in_stack_00000010 >> 0x12;
  if (uVar15 == 0) {
    uVar14 = in_stack_00000014 << 0xf | in_stack_00000010 >> 0x11 | 0x80000000;
  }
  uVar1 = *(ushort *)(__anon_973085890 + (in_stack_00000014 >> 9 & 0xfe));
  uVar12 = in_stack_00000010 << 0xe | local_54 >> 0x12;
  if (uVar15 == 0) {
    uVar12 = in_stack_00000010 << 0xf | local_54 >> 0x11;
  }
  uVar9 = (int)((ulonglong)uVar1 * 0x10000 *
                (ulonglong)
                (0xc0000000 -
                (int)(((ulonglong)uVar14 * (ulonglong)uVar1 * 0x10000 >> 0x20) *
                      (ulonglong)uVar1 * 0x10000 >> 0x20)) >> 0x20) << 1;
  uVar8 = (ulonglong)uVar14 * (ulonglong)uVar9 + ((ulonglong)uVar12 * (ulonglong)uVar9 >> 0x20);
  uVar17 = (uint)(uVar8 >> 0x20);
  uVar16 = (uint)((ulonglong)uVar17 * (ulonglong)uVar9);
  uVar20 = uVar16 + (int)((uVar8 & 0xffffffff) * (ulonglong)uVar9 >> 0x20);
  uVar10 = -uVar20;
  uVar21 = 0xc0000000 -
           ((int)((ulonglong)uVar17 * (ulonglong)uVar9 >> 0x20) + (uint)(uVar20 < uVar16) +
           (uint)(uVar20 != 0));
  uVar16 = (uint)((ulonglong)uVar17 * (ulonglong)uVar21);
  lVar4 = (ulonglong)uVar17 * (ulonglong)uVar10 + ((uVar8 & 0xffffffff) * (ulonglong)uVar10 >> 0x20)
  ;
  lVar2 = (ulonglong)uVar21 * (ulonglong)uVar9 + ((ulonglong)uVar10 * (ulonglong)uVar9 >> 0x20);
  uVar10 = (uint)lVar2;
  uVar20 = (uint)(lVar4 + (uVar8 & 0xffffffff) * (ulonglong)uVar21 >> 0x20);
  uVar22 = uVar16 + uVar20;
  uVar9 = uVar10 * 2;
  uVar18 = (int)((ulonglong)lVar2 >> 0x20) * 2 | uVar10 >> 0x1f;
  uVar10 = ((int)((ulonglong)uVar17 * (ulonglong)uVar21 >> 0x20) +
            (uint)(uVar20 < (uint)((ulonglong)lVar4 >> 0x20)) + (uint)(uVar22 < uVar16)) * 2 |
           uVar22 >> 0x1f;
  lVar2 = (ulonglong)uVar10 * (ulonglong)uVar18;
  uVar16 = (uint)lVar2;
  lVar4 = (ulonglong)uVar10 * (ulonglong)uVar9 +
          ((ulonglong)(uVar22 * 2) * (ulonglong)uVar9 >> 0x20);
  uVar10 = (uint)(lVar4 + (ulonglong)(uVar22 * 2) * (ulonglong)uVar18 >> 0x20);
  uVar17 = uVar16 + uVar10;
  uVar20 = 0xc0000000 -
           ((int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar10 < (uint)((ulonglong)lVar4 >> 0x20)) +
            (uint)(uVar17 < uVar16) + (uint)(uVar17 != 0));
  lVar2 = (ulonglong)uVar18 * (ulonglong)uVar20;
  uVar16 = (uint)lVar2;
  uVar10 = local_58 << 0xe;
  if (uVar15 == 0) {
    uVar10 = local_58 << 0xf;
  }
  lVar4 = (ulonglong)uVar18 * (ulonglong)-uVar17 + ((ulonglong)uVar9 * (ulonglong)-uVar17 >> 0x20);
  uVar20 = (uint)(lVar4 + (ulonglong)uVar9 * (ulonglong)uVar20 >> 0x20);
  uVar9 = local_54 << 0xe | local_58 >> 0x12;
  if (uVar15 == 0) {
    uVar9 = local_54 << 0xf | local_58 >> 0x11;
  }
  uVar21 = uVar16 + uVar20;
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 alo@[???]
                       Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 blo@[???] */
  uVar18 = ((int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar20 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar21 < uVar16)) * 2 | uVar21 >> 0x1f;
  uVar21 = uVar21 * 2;
  uVar15 = (uint)((ulonglong)uVar18 * (ulonglong)uVar9);
  uVar16 = (uint)((ulonglong)uVar18 * (ulonglong)uVar14);
  lVar2 = (ulonglong)uVar18 * (ulonglong)uVar10 + ((ulonglong)uVar21 * (ulonglong)uVar10 >> 0x20);
  lVar4 = (ulonglong)uVar18 * (ulonglong)uVar12 + ((ulonglong)uVar21 * (ulonglong)uVar12 >> 0x20);
  uVar17 = (uint)((ulonglong)uVar21 * (ulonglong)uVar9 + lVar2 >> 0x20);
  uVar22 = uVar15 + uVar17;
  uVar20 = uVar22 + (int)((ulonglong)uVar21 * (ulonglong)uVar12);
  lVar5 = (ulonglong)uVar21 * (ulonglong)uVar14 + lVar4;
  uVar9 = (int)((ulonglong)uVar18 * (ulonglong)uVar9 >> 0x20) +
          (uint)(uVar17 < (uint)((ulonglong)lVar2 >> 0x20)) + (uint)(uVar22 < uVar15);
  uVar12 = uVar9 + (int)lVar5 + (uint)(uVar20 < uVar22);
  uVar17 = (uint)((ulonglong)lVar5 >> 0x20);
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 alo@[???]
                       Unresolved local var: u128 blo@[???] */
  uVar15 = (uint)(uVar12 < uVar9);
  if (uVar12 == uVar9) {
    uVar15 = (uint)(uVar20 < uVar22);
  }
  uVar22 = uVar16 + uVar17;
  uVar15 = uVar22 + uVar15;
  uVar9 = (uint)((ulonglong)uVar15 * (ulonglong)uVar21);
  uVar16 = (int)((ulonglong)uVar18 * (ulonglong)uVar14 >> 0x20) +
           (uint)(uVar17 < (uint)((ulonglong)lVar4 >> 0x20)) + (uint)(uVar22 < uVar16) +
           (uint)(uVar15 < uVar22);
  uVar14 = (uint)((ulonglong)uVar16 * (ulonglong)uVar18);
  lVar2 = (ulonglong)uVar12 * (ulonglong)uVar21 + ((ulonglong)uVar20 * (ulonglong)uVar21 >> 0x20);
  uVar17 = (uint)((ulonglong)uVar20 * (ulonglong)uVar18 + lVar2 >> 0x20);
  lVar4 = (ulonglong)uVar16 * (ulonglong)uVar21 + ((ulonglong)uVar15 * (ulonglong)uVar21 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar15 * (ulonglong)uVar18;
  uVar22 = (uint)lVar5;
  lVar2 = (ulonglong)uVar12 * (ulonglong)uVar18 +
          (ulonglong)CONCAT14(uVar17 < (uint)((ulonglong)lVar2 >> 0x20),uVar17) +
          CONCAT44(uVar22,uVar9);
  uVar26 = (uint)lVar2;
  uVar17 = (uint)((ulonglong)lVar5 >> 0x20);
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 blo@[???]
                       Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 alo@[???] */
  uVar21 = (uint)((ulonglong)lVar2 >> 0x20);
  bVar3 = uVar21 < uVar22;
  if (uVar21 == uVar22) {
    bVar3 = uVar26 < uVar9;
  }
  uVar22 = uVar14 + uVar17;
  uVar9 = (uint)(uVar21 != 0);
  if (uVar21 == 0) {
    uVar9 = (uint)(uVar26 != 0);
  }
  uVar25 = uVar22 + bVar3;
  uVar21 = -(uVar21 + (uVar26 != 0));
  uVar24 = -uVar25 - uVar9;
  uVar18 = 0xc0000000 -
           ((int)((ulonglong)uVar16 * (ulonglong)uVar18 >> 0x20) +
            (uint)(uVar17 < (uint)((ulonglong)lVar4 >> 0x20)) + (uint)(uVar22 < uVar14) +
            (uint)(uVar25 < uVar22) + (uint)(uVar25 != 0) + (uint)(-uVar25 < uVar9));
  uVar14 = (uint)((ulonglong)uVar24 * (ulonglong)uVar15);
  lVar4 = (ulonglong)uVar18 * (ulonglong)uVar20 + ((ulonglong)uVar24 * (ulonglong)uVar20 >> 0x20);
  lVar2 = (ulonglong)uVar21 * (ulonglong)uVar16;
  uVar9 = (uint)lVar2;
  lVar5 = (ulonglong)uVar21 * (ulonglong)uVar15 + ((ulonglong)-uVar26 * (ulonglong)uVar15 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar18 * (ulonglong)uVar16);
  uVar17 = (uint)((ulonglong)uVar24 * (ulonglong)uVar12 + lVar4 >> 0x20);
  lVar4 = (ulonglong)uVar18 * (ulonglong)uVar12 +
          (ulonglong)CONCAT14(uVar17 < (uint)((ulonglong)lVar4 >> 0x20),uVar17);
  lVar6 = (ulonglong)uVar18 * (ulonglong)uVar15 + ((ulonglong)uVar24 * (ulonglong)uVar15 >> 0x20);
  uVar21 = (uint)((ulonglong)-uVar26 * (ulonglong)uVar16 + lVar5 >> 0x20);
  uVar12 = uVar14 + (int)lVar4;
  lVar7 = (ulonglong)uVar24 * (ulonglong)uVar16 + lVar6;
  uVar17 = (uint)lVar7;
  uVar22 = (uint)(uVar12 < uVar14);
  uVar14 = uVar9 + uVar21;
  uVar25 = uVar12 + uVar14;
  uVar15 = uVar17 + (int)((ulonglong)lVar4 >> 0x20) + uVar22;
  uVar26 = (uint)((ulonglong)lVar7 >> 0x20);
  uVar24 = (uint)(uVar25 - 4 < uVar25);
  uVar9 = uVar15 + (int)((ulonglong)lVar2 >> 0x20) +
                   (uint)(uVar21 < (uint)((ulonglong)lVar5 >> 0x20)) + (uint)(uVar14 < uVar9) +
          (uint)(uVar25 < uVar12);
  uVar21 = uVar20 + uVar26;
  uVar14 = (uint)(uVar9 < uVar15);
  if (uVar9 == uVar15) {
    uVar14 = (uint)(uVar25 < uVar12);
  }
  uVar23 = (uVar9 + uVar24) - 1;
  uVar12 = (uint)(uVar15 < uVar17);
  if (uVar15 == uVar17) {
    uVar12 = uVar22;
  }
  uVar12 = uVar21 + uVar12;
  uVar15 = (uint)(uVar23 < uVar9);
  if (uVar23 == uVar9) {
    uVar15 = uVar24;
  }
  uVar14 = uVar12 + uVar14;
  uVar15 = (uVar14 - 1) + uVar15;
  uVar14 = (((int)((ulonglong)uVar18 * (ulonglong)uVar16 >> 0x20) +
             (uint)(uVar26 < (uint)((ulonglong)lVar6 >> 0x20)) + (uint)(uVar21 < uVar20) +
             (uint)(uVar12 < uVar21) + (uint)(uVar14 < uVar12)) - (uint)(uVar14 == 0)) +
           (uint)(uVar15 < uVar14 - 1);
  uVar9 = uVar14 >> 0xd;
  uVar20 = uVar15 >> 0xd | uVar14 * 0x80000;
  local_58 = uVar25 - 4 >> 0xd | uVar23 * 0x80000;
  local_54 = uVar23 >> 0xd | uVar15 * 0x80000;
  uVar14 = (uint)((ulonglong)uVar20 * (ulonglong)local_58);
  uVar15 = (uint)((ulonglong)local_58 * (ulonglong)local_58);
  uVar12 = (uint)((ulonglong)local_54 * (ulonglong)local_54);
  lVar2 = (ulonglong)local_54 * (ulonglong)local_58 +
          ((ulonglong)local_58 * (ulonglong)local_58 >> 0x20);
  lVar4 = lVar2 + (ulonglong)local_54 * (ulonglong)local_58;
  uVar24 = (uint)lVar4;
  uVar16 = uVar14 * 2;
  uVar18 = uVar15 + local_58;
  uVar17 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar25 = local_58 + uVar18;
  uVar26 = (uint)(uVar18 < uVar15);
  uVar21 = uVar12 + uVar17;
  uVar22 = uVar24 + local_54 + uVar26;
  uVar18 = uVar21 + uVar16;
  uVar15 = (uint)(uVar22 < uVar24);
  if (uVar22 == uVar24) {
    uVar15 = uVar26;
  }
  uVar24 = uVar18 + uVar20;
  uVar26 = local_54 + uVar22 + (uint)(uVar25 < local_58);
  iVar19 = uVar26 + (uVar25 == 0xffffffff);
  uVar22 = uVar20 + uVar24 + uVar15;
  uVar15 = (int)((ulonglong)local_54 * (ulonglong)local_54 >> 0x20) +
           (uint)(uVar17 < (uint)((ulonglong)lVar2 >> 0x20)) + (uint)(uVar21 < uVar12) +
           (int)((ulonglong)uVar20 * (ulonglong)local_58 >> 0x20) * 2 + uVar20 * local_54 +
           local_58 * uVar9 * 2 + uVar20 * local_54 + (uint)(uVar16 < uVar14) +
           (uint)(uVar18 < uVar21) + uVar10 * -4 + uVar9 + (uint)(uVar24 < uVar18) +
           (uint)(uVar24 + uVar15 < uVar24);
  uVar14 = (uint)(uVar26 < local_54);
  if (uVar26 == local_54) {
    uVar14 = (uint)(uVar25 < local_58);
  }
  uVar14 = uVar22 + uVar14;
  local_58 = -((int)uVar15 >> 0x1f) + local_58;
  uVar12 = uVar14 + (uVar25 == 0xffffffff && iVar19 == 0);
  local_50 = (uint)(local_58 < (uint)-((int)uVar15 >> 0x1f));
  local_54 = local_54 + local_50;
  a._12_4_ = uVar9 + uVar15 + (uint)(uVar22 < uVar20) + (uint)(uVar14 < uVar22) +
             (uint)(uVar12 < uVar14);
  if (local_54 != 0) {
    local_50 = 0;
  }
  local_50 = uVar20 + local_50;
  local_4c = uVar9 + (local_50 < uVar20) & 0xffff | uVar11 * 0x8000 + 0x1fff8000 & 0xffff0000;
  in_stack_00000014 = local_4c;
  in_stack_00000010 = local_50;
  if ((uVar25 != 0xffffffff || uVar12 != 0) || (iVar19 != 0 || a._12_4_ != 0)) {
                    /* Unresolved local var: u128 tiny@[???]
                       Unresolved local var: f128 t@[???] */
    a._0_4_ = &local_38;
    a._4_4_ = &local_58;
    a._8_4_ = &local_48;
    local_3c = (a._12_4_ ^ uVar15) & 0x80000000 | 0x10000;
    local_40 = 0;
    local_44 = 0;
    local_48 = 0;
    b._4_4_ = in_stack_ffffff64;
    b._0_4_ = in_stack_ffffff60;
    b._8_4_ = in_stack_ffffff68;
    b._12_4_ = in_stack_ffffff6c;
    add_f128((f128)a,(f128)b);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_58 = local_38;
    local_54 = local_34;
    in_stack_00000014 = local_2c;
    in_stack_00000010 = local_30;
  }
LAB_000406d8:
  puVar13[2] = in_stack_00000010;
  *puVar13 = local_58;
  puVar13[3] = in_stack_00000014;
  puVar13[1] = local_54;
  return;
}

