
void sqrtq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  ushort uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  uint *puVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  bool bVar27;
  bool bVar28;
  bool bVar29;
  undefined1 in_q0 [16];
  undefined1 in_q1 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  uint in_stack_00000000;
  uint in_stack_00000004;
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
  puVar9 = (uint *)x.lo;
                    /* Unresolved local var: u128 top@[???]
                       Unresolved local var: u128 ix@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} r@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} s@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} d@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} u@[???]
                       Unresolved local var: u128 m@[???]
                       Unresolved local var: u128 d1@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: u128 d2@[???] */
  bVar27 = 0x7ffe < in_stack_00000004 >> 0x10;
  uVar10 = (in_stack_00000004 >> 0x10) - 0x7fff;
  if (bVar27 < (bVar27 < (bVar27 < (0xffff8001 < uVar10)))) {
    uVar10 = in_stack_00000004 >> 0x10;
    local_64 = local_54;
    local_68 = local_58;
  }
  else {
    local_50 = in_stack_00000000;
    local_4c = in_stack_00000004;
    if ((local_58 == 0 && in_stack_00000000 == 0) &&
        (local_54 == 0 && in_stack_00000004 == 0x80000000)) goto LAB_000341b8;
    uVar15 = 0;
    if ((local_58 != 0 || in_stack_00000000 != 0) || (local_54 != 0 || in_stack_00000004 != 0)) {
      uVar10 = 0x7fff0000;
      uVar15 = local_54 | in_stack_00000004 ^ 0x7fff0000;
    }
    if ((local_58 == 0 && in_stack_00000000 == 0) &&
        (local_54 == 0 && in_stack_00000004 == 0 || uVar15 == 0)) goto LAB_000341b8;
    if (uVar10 <= in_stack_00000004 &&
        (uint)(-in_stack_00000000 < (uint)(-local_54 < (uint)(local_58 == 0))) <=
        uVar10 - in_stack_00000004) {
      local_58 = 0;
      local_4c = 0x7fff8000;
      local_54 = 0;
      local_50 = 0;
      goto LAB_000341b8;
    }
    b.lo._4_4_ = in_stack_00000004;
    b.lo._0_4_ = in_stack_00000000;
    b.hi = 0;
    a.hi = x.hi;
    a.lo = ZEXT48(&local_68);
    __multf3(a,b);
    uVar10 = (local_5c >> 0x10) - 0x70;
    in_stack_00000000 = local_60;
    in_stack_00000004 = local_5c;
  }
  bVar27 = (uVar10 & 1) == 0;
  uVar15 = (in_stack_00000004 & 0x1ffff) << 0xe | in_stack_00000000 >> 0x12;
  uVar1 = *(ushort *)(DAT_00034284 + 0x33e0c + ((in_stack_00000004 & 0x1ffff) >> 10) * 2);
  if (bVar27) {
    uVar15 = in_stack_00000004 << 0xf | in_stack_00000000 >> 0x11 | 0x80000000;
  }
  uVar22 = in_stack_00000000 << 0xe | local_64 >> 0x12;
  if (bVar27) {
    uVar22 = in_stack_00000000 << 0xf | local_64 >> 0x11;
  }
  uVar11 = (int)((ulonglong)
                 (0xc0000000 -
                 (int)((ulonglong)uVar1 * 0x10000 *
                       ((ulonglong)uVar1 * 0x10000 * (ulonglong)uVar15 >> 0x20) >> 0x20)) *
                 (ulonglong)uVar1 * 0x10000 >> 0x20) << 1;
  uVar2 = (ulonglong)uVar11 * (ulonglong)uVar15 + ((ulonglong)uVar11 * (ulonglong)uVar22 >> 0x20);
  uVar17 = (uint)(uVar2 >> 0x20);
  uVar25 = local_64 << 0xe | local_68 >> 0x12;
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar17 + ((ulonglong)uVar11 * (uVar2 & 0xffffffff) >> 0x20)
  ;
  iVar16 = (int)lVar3;
  uVar19 = local_68 << 0xe;
  if (bVar27) {
    uVar19 = local_68 << 0xf;
    uVar25 = local_64 << 0xf | local_68 >> 0x11;
  }
  uVar12 = -iVar16;
  uVar13 = 0xc0000000 - ((int)((ulonglong)lVar3 >> 0x20) + (uint)(iVar16 != 0));
  lVar3 = (ulonglong)uVar12 * (ulonglong)uVar17 + ((ulonglong)uVar12 * (uVar2 & 0xffffffff) >> 0x20)
  ;
  uVar20 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar13 * (uVar2 & 0xffffffff);
  uVar23 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar27 = CARRY4((uint)lVar4,(uint)lVar3);
  uVar2 = ((ulonglong)uVar11 * (ulonglong)uVar13 + ((ulonglong)uVar11 * (ulonglong)uVar12 >> 0x20))
          * 2;
  uVar12 = (uint)(uVar2 >> 0x20);
  uVar7 = ((ulonglong)uVar13 * (ulonglong)uVar17 +
          (ulonglong)
          CONCAT14(CARRY4(uVar20,uVar23) || CARRY4(uVar20 + uVar23,(uint)bVar27),
                   uVar20 + uVar23 + (uint)bVar27)) * 2;
  uVar11 = (uint)(uVar7 >> 0x20);
  lVar4 = (ulonglong)uVar12 * (uVar7 & 0xffffffff);
  uVar13 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (uVar2 & 0xffffffff) * (ulonglong)uVar11 +
          ((uVar2 & 0xffffffff) * (uVar7 & 0xffffffff) >> 0x20);
  uVar17 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar27 = CARRY4((uint)lVar4,(uint)lVar3);
  lVar3 = (ulonglong)uVar12 * (ulonglong)uVar11 +
          (ulonglong)
          CONCAT14(CARRY4(uVar17,uVar13) || CARRY4(uVar17 + uVar13,(uint)bVar27),
                   uVar17 + uVar13 + (uint)bVar27);
  iVar16 = (int)lVar3;
  uVar11 = -iVar16;
  uVar17 = 0xc0000000 - ((int)((ulonglong)lVar3 >> 0x20) + (uint)(iVar16 != 0));
  lVar4 = (ulonglong)uVar17 * (uVar2 & 0xffffffff);
  uVar13 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar12 + ((ulonglong)uVar11 * (uVar2 & 0xffffffff) >> 0x20)
  ;
  uVar11 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar27 = CARRY4((uint)lVar4,(uint)lVar3);
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 alo@[???]
                       Unresolved local var: u128 blo@[???]
                       Unresolved local var: u128 bhi@[???] */
  uVar7 = ((ulonglong)uVar17 * (ulonglong)uVar12 +
          (ulonglong)
          CONCAT14(CARRY4(uVar11,uVar13) || CARRY4(uVar11 + uVar13,(uint)bVar27),
                   uVar11 + uVar13 + (uint)bVar27)) * 2;
  uVar2 = (ulonglong)uVar22 * (uVar7 & 0xffffffff);
  uVar20 = (uint)uVar2;
  uVar12 = (uint)(uVar7 >> 0x20);
  lVar5 = (ulonglong)uVar15 * (uVar7 & 0xffffffff);
  uVar17 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (ulonglong)uVar22 * (ulonglong)uVar12 + (uVar2 >> 0x20);
  uVar11 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar13 = (uint)(lVar5 + lVar3);
  lVar4 = (ulonglong)uVar19 * (ulonglong)uVar12 + ((ulonglong)uVar19 * (uVar7 & 0xffffffff) >> 0x20)
  ;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar15 * (ulonglong)uVar12 +
          (ulonglong)
          CONCAT14(CARRY4(uVar11,uVar17) ||
                   CARRY4(uVar11 + uVar17,(uint)CARRY4((uint)lVar5,(uint)lVar3)),
                   (int)((ulonglong)(lVar5 + lVar3) >> 0x20));
  uVar15 = (uint)lVar3;
  lVar5 = (ulonglong)uVar25 * (uVar7 & 0xffffffff);
  uVar11 = (uint)((ulonglong)lVar5 >> 0x20);
  bVar27 = CARRY4((uint)lVar5,(uint)lVar4);
  lVar4 = (ulonglong)uVar25 * (ulonglong)uVar12 +
          (ulonglong)
          CONCAT14(CARRY4(uVar22,uVar11) || CARRY4(uVar22 + uVar11,(uint)bVar27),
                   uVar22 + uVar11 + (uint)bVar27);
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar8 = lVar4 + CONCAT44(uVar13,uVar20);
  bVar27 = CARRY4(uVar22,uVar13) || CARRY4(uVar22 + uVar13,(uint)CARRY4((uint)lVar4,uVar20));
  uVar26 = (uint)(uVar8 >> 0x20);
  uVar17 = uVar15 + bVar27;
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 alo@[???]
                       Unresolved local var: u128 blo@[???] */
  uVar24 = (int)((ulonglong)lVar3 >> 0x20) + (uint)CARRY4(uVar15,(uint)bVar27);
  uVar2 = (uVar7 & 0xffffffff) * (ulonglong)uVar17;
  uVar15 = (uint)uVar2;
  lVar3 = (uVar7 & 0xffffffff) * (ulonglong)uVar24 + (uVar2 >> 0x20);
  uVar22 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar5 = (ulonglong)uVar12 * (ulonglong)uVar17;
  uVar11 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar13 = (uint)(lVar3 + lVar5);
  lVar4 = (uVar7 & 0xffffffff) * (ulonglong)uVar26 +
          ((uVar7 & 0xffffffff) * (uVar8 & 0xffffffff) >> 0x20);
  uVar25 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar6 = (ulonglong)uVar12 * (uVar8 & 0xffffffff);
  uVar20 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar3 = (ulonglong)uVar12 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar22,uVar11) ||
                   CARRY4(uVar22 + uVar11,(uint)CARRY4((uint)lVar5,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar5) >> 0x20));
  uVar11 = (uint)lVar3;
  bVar27 = CARRY4((uint)lVar6,(uint)lVar4);
  lVar4 = (ulonglong)uVar12 * (ulonglong)uVar26 +
          (ulonglong)
          CONCAT14(CARRY4(uVar25,uVar20) || CARRY4(uVar25 + uVar20,(uint)bVar27),
                   uVar25 + uVar20 + (uint)bVar27);
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = lVar4 + CONCAT44(uVar13,uVar15);
  iVar14 = (int)lVar5;
  bVar28 = CARRY4(uVar13,uVar22) || CARRY4(uVar13 + uVar22,(uint)CARRY4(uVar15,(uint)lVar4));
  iVar18 = (int)((ulonglong)lVar5 >> 0x20);
  iVar16 = uVar11 + bVar28;
  bVar27 = (uint)-iVar18 < (uint)(iVar14 == 0);
  uVar15 = -(iVar18 + (uint)(iVar14 != 0));
  uVar22 = -(iVar16 + (uint)!bVar27);
  uVar25 = 0xc0000000 -
           ((int)((ulonglong)lVar3 >> 0x20) + (uint)CARRY4(uVar11,(uint)bVar28) +
           (uint)((uint)bVar27 <= (uint)-iVar16));
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 blo@[???]
                       Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 alo@[???] */
  uVar11 = (uint)((ulonglong)uVar17 * (ulonglong)uVar22);
  lVar3 = (ulonglong)uVar17 * (ulonglong)uVar25 + ((ulonglong)uVar17 * (ulonglong)uVar22 >> 0x20);
  uVar20 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar5 = (ulonglong)uVar24 * (ulonglong)uVar22;
  uVar13 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar12 = (uint)(lVar3 + lVar5);
  lVar4 = (uVar8 & 0xffffffff) * (ulonglong)uVar25 +
          ((uVar8 & 0xffffffff) * (ulonglong)uVar22 >> 0x20);
  uVar23 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar21 = (uint)((ulonglong)uVar26 * (ulonglong)uVar22 >> 0x20);
  lVar3 = (ulonglong)uVar24 * (ulonglong)uVar25 +
          (ulonglong)
          CONCAT14(CARRY4(uVar20,uVar13) ||
                   CARRY4(uVar20 + uVar13,(uint)CARRY4((uint)lVar5,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar5) >> 0x20));
  uVar13 = (uint)lVar3;
  bVar27 = CARRY4((uint)((ulonglong)uVar26 * (ulonglong)uVar22),(uint)lVar4);
  lVar4 = (ulonglong)uVar26 * (ulonglong)uVar25 +
          (ulonglong)
          CONCAT14(CARRY4(uVar23,uVar21) || CARRY4(uVar23 + uVar21,(uint)bVar27),
                   uVar23 + uVar21 + (uint)bVar27);
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar6 = lVar4 + CONCAT44(uVar12,uVar11);
  bVar28 = CARRY4(uVar12,uVar22) || CARRY4(uVar12 + uVar22,(uint)CARRY4(uVar11,(uint)lVar4));
  uVar22 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar12 = uVar13 + bVar28;
  lVar4 = (ulonglong)uVar17 * (ulonglong)uVar15 +
          ((ulonglong)uVar17 * (ulonglong)(uint)-iVar14 >> 0x20);
  uVar17 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = (ulonglong)uVar24 * (ulonglong)(uint)-iVar14;
  uVar11 = (uint)((ulonglong)lVar5 >> 0x20);
  bVar27 = CARRY4((uint)lVar5,(uint)lVar4);
  lVar4 = (ulonglong)uVar24 * (ulonglong)uVar15 +
          (ulonglong)
          CONCAT14(CARRY4(uVar17,uVar11) || CARRY4(uVar17 + uVar11,(uint)bVar27),
                   uVar17 + uVar11 + (uint)bVar27);
  uVar11 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar15 = (uint)(lVar6 + lVar4);
  bVar29 = CARRY4(uVar22,uVar11) || CARRY4(uVar22 + uVar11,(uint)CARRY4((uint)lVar6,(uint)lVar4));
  uVar22 = (uint)((ulonglong)(lVar6 + lVar4) >> 0x20);
  uVar17 = uVar12 + bVar29;
  bVar27 = uVar22 < (3 < uVar15);
  uVar11 = uVar22 - (3 >= uVar15);
  uVar25 = uVar17 - (uVar22 == 0 && !bVar27);
  uVar23 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)CARRY4(uVar13,(uint)bVar28) +
           (uint)CARRY4(uVar12,(uint)bVar29)) -
           (uint)(uVar17 == 0 && (uVar22 != 0 || bVar27) <= uVar17);
  uVar20 = uVar25 >> 0xd | uVar23 * 0x80000;
  uVar13 = uVar11 >> 0xd | uVar25 * 0x80000;
  uVar12 = uVar15 - 4 >> 0xd | uVar11 * 0x80000;
  uVar15 = uVar23 >> 0xd;
  uVar11 = (uint)((ulonglong)uVar12 * (ulonglong)uVar20);
  uVar21 = (uint)((ulonglong)uVar12 * (ulonglong)uVar12);
  lVar3 = (ulonglong)uVar12 * (ulonglong)uVar13 + ((ulonglong)uVar12 * (ulonglong)uVar12 >> 0x20);
  uVar17 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar12 * (ulonglong)uVar13;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar25 = (uint)(lVar3 + lVar4);
  lVar3 = (ulonglong)uVar13 * (ulonglong)uVar13 +
          (ulonglong)
          CONCAT14(CARRY4(uVar17,uVar22) ||
                   CARRY4(uVar17 + uVar22,(uint)CARRY4((uint)lVar4,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20)) +
          CONCAT44(uVar15 * uVar12 +
                   uVar20 * uVar13 + (int)((ulonglong)uVar12 * (ulonglong)uVar20 >> 0x20) * 2 +
                   uVar20 * uVar13 + uVar15 * uVar12 + (uint)CARRY4(uVar11,uVar11),uVar11 * 2);
  uVar22 = (uint)lVar3;
  uVar24 = uVar21 + uVar12;
  bVar27 = CARRY4(uVar25,uVar13) || CARRY4(uVar25 + uVar13,(uint)CARRY4(uVar21,uVar12));
  uVar17 = uVar25 + uVar13 + (uint)CARRY4(uVar21,uVar12);
  uVar25 = uVar22 + uVar20 + (uint)bVar27;
  uVar11 = (int)((ulonglong)lVar3 >> 0x20) + uVar19 * -4 + (uVar23 >> 0xd) +
           (uint)(CARRY4(uVar22,uVar20) || CARRY4(uVar22 + uVar20,(uint)bVar27));
  uVar22 = -((int)uVar11 >> 0x1f);
  local_58 = uVar12 + uVar22;
  bVar27 = CARRY4(uVar13,(uint)CARRY4(uVar12,uVar22));
  local_54 = uVar13 + CARRY4(uVar12,uVar22);
  local_50 = uVar20 + bVar27;
  local_4c = (uVar15 + CARRY4(uVar20,(uint)bVar27) & 0xffff) +
             (uVar10 * 0x8000 + 0x1fff8000 & 0xffff0000);
  uVar10 = uVar12 + uVar24;
  bVar28 = CARRY4(uVar13,uVar17) || CARRY4(uVar13 + uVar17,(uint)CARRY4(uVar12,uVar24));
  uVar22 = uVar13 + uVar17 + (uint)CARRY4(uVar12,uVar24);
  uVar19 = uVar20 + uVar25 + (uint)bVar28;
  bVar27 = CARRY4(uVar22,(uint)(0xfffffffe < uVar10));
  uVar15 = uVar15 + uVar11 + (uint)(CARRY4(uVar20,uVar25) || CARRY4(uVar20 + uVar25,(uint)bVar28)) +
           (uint)CARRY4(uVar19,(uint)bVar27);
  if (!((uVar10 == 0xffffffff && uVar19 + bVar27 == 0) &&
       (uVar22 + (0xfffffffe < uVar10) == 0 && uVar15 == 0))) {
                    /* Unresolved local var: f128 t@[???] */
    local_40 = 0;
    local_44 = 0;
    local_48 = 0;
    local_3c = (uVar15 ^ uVar11) & 0x80000000 | 0x10000;
    add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_50 = local_30;
    local_54 = local_34;
    local_58 = local_38;
    local_4c = local_2c;
  }
LAB_000341b8:
  *puVar9 = local_58;
  puVar9[1] = local_54;
  puVar9[2] = local_50;
  puVar9[3] = local_4c;
  return;
}

