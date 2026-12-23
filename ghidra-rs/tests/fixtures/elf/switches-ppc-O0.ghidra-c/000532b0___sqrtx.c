
compiler_rt_f80__struct_2_Abi *
__sqrtx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  bool bVar1;
  ulonglong uVar2;
  int iVar3;
  int iVar4;
  compiler_rt_f80__struct_2_Abi *pcVar5;
  ulonglong in_r5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong in_r6;
  ulonglong uVar8;
  int iVar9;
  uint in__r7;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  int iVar15;
  longlong lVar16;
  longlong lVar17;
  ulonglong uVar18;
  int iVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  int iVar23;
  ulonglong uVar22;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  compiler_rt_f80__struct_2_Abi local_e8;
  compiler_rt_f80__struct_2_Abi *local_d8 [3];
  byte local_cb;
  undefined4 local_c8;
  undefined4 local_c4;
  undefined4 local_c0;
  undefined4 local_bc;
  undefined4 local_b8;
  uint local_b4;
  uint local_b0;
  uint local_ac;
  compiler_rt_f80__struct_2_Abi local_a8;
  undefined4 local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  uint local_84;
  int local_80;
  undefined4 local_7c;
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  uint local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  compiler_rt_f80__struct_2_Abi local_58 [5];
  
                    /* Unresolved local var: u80 top@[???]
                       Unresolved local var: u80 ix@[???]
                       Unresolved local var: u80 m@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} r@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} s@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} d@[???]
                       Unresolved local var: struct_{_u32,_u64,_u80_} u@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: u80 d1@[???]
                       Unresolved local var: u80 d2@[???]
                       Unresolved local var: f80 y@[???] */
  uVar11 = (ulonglong)in__r7 & 0xffff;
  if ((in__r7 - 0x7fff & 0xffff) < 0x8002) {
    uVar22 = 0;
    if (((in_r6 == 0 && uVar11 == 0x8000) && in_r5 == 0) ||
       (uVar22 = 0, (in_r6 == 0 && (in__r7 & 0xffff) == 0) && in_r5 == 0)) goto LAB_00053a68;
    uVar22 = 0;
    if ((in_r6 == 0 && uVar11 == 0x7fff) && (in_r5 ^ 0x80000000) == 0) goto LAB_00053a68;
    if (((in_r5 ^ 0x80000000) & 0xffffffff) == 0) {
      uVar22 = (ulonglong)((int)in_r6 == 0);
    }
    else {
      uVar22 = (~in_r5 & 0xffffffff) >> 0x1f;
    }
    if (uVar11 != 0x7fff) {
      uVar22 = (ulonglong)(uVar11 < 0x7fff);
    }
    if (uVar22 == 0) {
      __subxf3((compiler_rt_f80__struct_2_Abi *)local_d8,(compiler_rt_f80__struct_2_Abi *)0x0,
               (compiler_rt_f80__struct_2_Abi *)in_r5);
      pcVar5 = __divxf3(&local_e8,(compiler_rt_f80__struct_2_Abi *)(uint)local_cb,local_d8[0]);
      uVar22 = ZEXT48(pcVar5);
      in_r6 = (ulonglong)local_e8.mantissa._4_4_;
      in_r5 = (ulonglong)local_e8.mantissa._0_4_;
      in__r7 = (uint)local_e8.exponent;
      goto LAB_00053a68;
    }
    __mulxf3(local_58,(compiler_rt_f80__struct_2_Abi *)uVar22,(compiler_rt_f80__struct_2_Abi *)in_r5
            );
    local_5c = 0;
    local_60 = 0;
    local_64 = 0;
    local_68 = 0;
    local_70 = 0;
    local_74 = 0;
    local_78 = 0;
    local_6c = (uint)local_58[0].exponent;
    uVar11 = (ulonglong)local_58[0].exponent - 0x3f;
    in_r5 = (ulonglong)local_58[0].mantissa._0_4_;
    in_r6 = (ulonglong)local_58[0].mantissa._4_4_;
    if ((uVar11 & 1) == 0) goto LAB_000534e4;
LAB_00053330:
    uVar10 = (in_r6 & 0x1ffff) << 0xf;
    uVar8 = (in_r5 & 0x1ffff) << 0xf | (in_r6 & 0xffffffff) >> 0x11;
    bVar1 = false;
    uVar22 = (in_r5 & 0xffffffff) >> 0x11;
  }
  else {
    if ((in__r7 & 1) != 0) goto LAB_00053330;
LAB_000534e4:
    uVar10 = (in_r6 & 0xffff) << 0x10;
    uVar8 = (in_r5 & 0xffff) << 0x10 | (in_r6 & 0xffffffff) >> 0x10;
    bVar1 = true;
    uVar22 = (in_r5 & 0xffffffff) >> 0x10;
  }
  uVar20 = (in_r5 & 0xffffffff) >> 0x19 & 0x3f;
  if (!bVar1) {
    uVar20 = uVar20 | 0x40;
  }
  uVar12 = uVar22 << 0x10 | uVar8 >> 0x10;
  lVar6 = (ulonglong)*(ushort *)(__anon_637540607 + (int)(uVar20 << 1)) * 0x10000;
  lVar16 = (lVar6 * (-((uVar12 * lVar6 >> 0x20) * lVar6 >> 0x20) - 0x40000000 & 0xffffffff) >> 0x20
           & 0x7fffffff) * 2;
  uVar7 = (uVar8 & 0xffff) << 0x10 | uVar10 >> 0x10;
  uVar20 = lVar16 * uVar7 >> 0x20;
  iVar3 = (int)lVar16;
  uVar13 = (longlong)iVar3 * (longlong)(int)uVar12;
  uVar14 = uVar13 + uVar20;
  uVar18 = (lVar16 * uVar12 >> 0x20) + (ulonglong)CARRY8(uVar13,uVar20);
  uVar20 = (uVar14 & 0xffffffff) * lVar16 >> 0x20;
  iVar4 = (int)uVar18;
  lVar6 = (longlong)iVar4 * (longlong)iVar3 + uVar20;
  uVar12 = -lVar6;
  uVar28 = -(((uVar18 & 0xffffffff) * lVar16 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar4 * (longlong)iVar3,uVar20) + (ulonglong)(lVar6 != 0))
           - 0x40000000;
  uVar20 = (uVar12 & 0xffffffff) * lVar16 >> 0x20;
  iVar9 = (int)uVar28;
  uVar13 = (uVar14 & 0xffffffff) * (uVar12 & 0xffffffff) >> 0x20;
  uVar2 = (longlong)iVar4 * (longlong)(int)uVar12;
  local_7c = 0;
  local_88 = 0;
  uVar29 = (longlong)iVar9 * (longlong)iVar3 + uVar20;
  uVar24 = ((uVar18 & 0xffffffff) * (uVar12 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar2,uVar13)
  ;
  uVar12 = ((uVar14 & 0xffffffff) * (uVar28 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar14 * (longlong)iVar9,uVar2 + uVar13);
  uVar13 = uVar24 + uVar12;
  uVar2 = (longlong)iVar4 * (longlong)iVar9 + uVar13;
  lVar6 = (uVar2 & 0x7fffffff) * 2;
  lVar17 = (uVar29 & 0x7fffffff) * 2;
  uVar2 = (((uVar18 & 0xffffffff) * (uVar28 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8(uVar24,uVar12) +
           (ulonglong)CARRY8((longlong)iVar4 * (longlong)iVar9,uVar13) & 0x7fffffff) << 1 |
          (uVar2 & 0xffffffff) >> 0x1f;
  uVar12 = (ulonglong)(lVar6 * lVar17) >> 0x20;
  uVar24 = (((uVar28 & 0xffffffff) * lVar16 >> 0x20) +
            (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar3,uVar20) & 0x7fffffff) << 1 |
           (uVar29 & 0xffffffff) >> 0x1f;
  local_8c = 0;
  local_90 = 0;
  uVar20 = (longlong)(int)uVar2 * (longlong)(int)lVar17;
  local_94 = 0;
  local_98 = 0;
  uVar18 = (uVar2 * lVar17 >> 0x20) + (ulonglong)CARRY8(uVar20,uVar12);
  iVar3 = (int)uVar24;
  uVar12 = (lVar6 * uVar24 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)lVar6 * (longlong)iVar3,uVar20 + uVar12);
  uVar13 = uVar18 + uVar12;
  uVar14 = (longlong)(int)uVar2 * (longlong)iVar3;
  lVar6 = uVar14 + uVar13;
  uVar20 = -lVar6;
  uVar13 = -((uVar2 * uVar24 >> 0x20) + (ulonglong)CARRY8(uVar18,uVar12) +
             (ulonglong)CARRY8(uVar14,uVar13) + (ulonglong)(lVar6 != 0)) - 0x40000000;
  uVar12 = lVar17 * (uVar20 & 0xffffffff) >> 0x20;
  uVar14 = (longlong)iVar3 * (longlong)(int)uVar20;
                    /* Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar29 = (uVar22 & 0xff) << 0x18 | uVar8 >> 8;
  uVar2 = (longlong)iVar3 * (longlong)(int)uVar13;
  uVar18 = (uVar24 * (uVar20 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar14,uVar12);
  uVar20 = (lVar17 * (uVar13 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)lVar17 * (longlong)(int)uVar13,uVar14 + uVar12);
  uVar12 = uVar18 + uVar20;
  uVar30 = uVar2 + uVar12;
  uVar20 = (uVar24 * (uVar13 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar18,uVar20) +
           (ulonglong)CARRY8(uVar2,uVar12);
  uVar28 = (uVar20 & 0xffffffff) >> 0x17 & 0xff;
  uVar18 = (uVar20 & 0x7fffff) << 9 | (uVar30 & 0xffffffff) >> 0x17;
  uVar14 = (uVar30 & 0xffffffff) >> 0xf & 0xff;
  lVar6 = (uVar30 & 0x7fff) * 0x20000;
  uVar12 = uVar18 * uVar29 >> 0x20;
  iVar9 = (int)uVar28;
  iVar19 = (int)uVar29;
  uVar31 = (longlong)iVar9 * (longlong)iVar19 + uVar12;
  iVar3 = (int)uVar18;
  iVar23 = (int)(uVar22 >> 8);
  uVar32 = (longlong)iVar3 * (longlong)iVar23 + uVar31;
  uVar20 = lVar6 * uVar29 >> 0x20;
  iVar15 = (int)uVar14;
  uVar25 = (longlong)iVar15 * (longlong)iVar19 + uVar20;
  uVar30 = (longlong)(int)lVar6 * (longlong)iVar23;
  uVar13 = uVar18 * uVar10 >> 0x20;
  uVar24 = (longlong)iVar9 * (longlong)(int)uVar10;
  uVar21 = uVar24 + uVar13;
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???] */
  iVar4 = (int)(uVar8 & 0xff);
  uVar2 = (longlong)iVar3 * (longlong)iVar4;
  uVar8 = (longlong)iVar9 * (longlong)iVar4 +
          (uVar28 * uVar10 >> 0x20) + (ulonglong)CARRY8(uVar24,uVar13) +
          (uVar18 * (uVar8 & 0xff) >> 0x20) + (ulonglong)CARRY8(uVar2,uVar21);
  uVar13 = uVar8 * 0x1000000 & 0xff000000 | (uVar2 + uVar21 & 0xffffffff) >> 8;
  uVar21 = uVar8 >> 8 & 0xff;
  uVar24 = (longlong)iVar3 * (longlong)iVar19;
  uVar2 = uVar13 + uVar24;
  uVar8 = (ulonglong)CARRY8(uVar13,uVar24);
  uVar13 = uVar21 + uVar32 + (ulonglong)CARRY8(uVar13,uVar24);
  uVar20 = (longlong)iVar15 * (longlong)iVar23 +
           (uVar14 * uVar29 >> 0x20) + (ulonglong)CARRY8((longlong)iVar15 * (longlong)iVar19,uVar20)
           + (lVar6 * (uVar22 >> 8) >> 0x20) + (ulonglong)CARRY8(uVar30,uVar25);
  uVar30 = uVar20 * 0x1000000 & 0xff000000 | (uVar30 + uVar25 & 0xffffffff) >> 8;
  uVar25 = uVar20 >> 8 & 0xff;
  uVar24 = uVar2 + uVar30;
  uVar20 = (ulonglong)CARRY8(uVar2,uVar30);
  uVar30 = uVar13 + uVar25 + (ulonglong)CARRY8(uVar2,uVar30);
                    /* Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar2 = uVar30 & 0xff;
  uVar22 = (longlong)iVar9 * (longlong)iVar23 +
           (uVar28 * uVar29 >> 0x20) + (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar19,uVar12)
           + (uVar18 * (uVar22 >> 8) >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar3 * (longlong)iVar23,uVar31) +
           (ulonglong)(CARRY8(uVar32,uVar8) || CARRY8(uVar21,uVar32 + uVar8)) +
           (ulonglong)(CARRY8(uVar25,uVar20) || CARRY8(uVar13,uVar25 + uVar20));
  uVar33 = uVar22 >> 8 & 0xff;
  uVar26 = uVar22 * 0x1000000 & 0xff000000 | (uVar30 & 0xffffffff) >> 8;
  uVar20 = uVar26 * uVar18 >> 0x20;
  iVar23 = (int)uVar33;
  uVar25 = (longlong)iVar23 * (longlong)iVar3 + uVar20;
  iVar19 = (int)uVar26;
  uVar31 = (longlong)iVar19 * (longlong)iVar9 + uVar25;
  uVar22 = uVar26 * lVar6 >> 0x20;
  uVar13 = (longlong)iVar23 * (longlong)(int)lVar6;
  uVar29 = uVar13 + uVar22;
  uVar8 = (uVar24 & 0xffffffff) * uVar18 >> 0x20;
  iVar4 = (int)uVar2;
  uVar12 = (longlong)iVar4 * (longlong)iVar3 + uVar8;
  uVar22 = (longlong)iVar23 * (longlong)iVar15 +
           (uVar33 * lVar6 >> 0x20) + (ulonglong)CARRY8(uVar13,uVar22) + (uVar26 * uVar14 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar19 * (longlong)iVar15,uVar29);
  uVar21 = uVar22 >> 8 & 0xff;
  uVar14 = uVar22 * 0x1000000 & 0xff000000 |
           ((longlong)iVar19 * (longlong)iVar15 + uVar29 & 0xffffffff) >> 8;
  uVar13 = (longlong)(int)uVar24 * (longlong)iVar9;
  uVar22 = (longlong)iVar4 * (longlong)iVar9 +
           (uVar2 * uVar18 >> 0x20) + (ulonglong)CARRY8((longlong)iVar4 * (longlong)iVar3,uVar8) +
           ((uVar24 & 0xffffffff) * uVar28 >> 0x20) + (ulonglong)CARRY8(uVar13,uVar12);
  uVar12 = uVar22 * 0x1000000 & 0xff000000 | (uVar13 + uVar12 & 0xffffffff) >> 8;
  uVar8 = (longlong)iVar19 * (longlong)iVar3;
  uVar30 = uVar8 + uVar14;
  uVar13 = uVar22 >> 8 & 0xff;
  uVar22 = (ulonglong)CARRY8(uVar8,uVar14);
  uVar29 = uVar31 + uVar21 + (ulonglong)CARRY8(uVar8,uVar14);
  lVar6 = uVar30 + uVar12;
  uVar8 = (ulonglong)CARRY8(uVar30,uVar12);
  lVar16 = uVar29 + uVar13 + (ulonglong)CARRY8(uVar30,uVar12);
  uVar12 = -lVar6;
  uVar30 = -((ulonglong)(lVar6 != 0) + lVar16);
                    /* Unresolved local var: u80 bhi@[???]
                       Unresolved local var: u80 ahi@[???]
                       Unresolved local var: u80 alo@[???]
                       Unresolved local var: u80 blo@[???] */
  uVar14 = uVar30 & 0xff;
  uVar22 = -((longlong)iVar23 * (longlong)iVar9 +
             (uVar33 * uVar18 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar23 * (longlong)iVar3,uVar20) +
             (uVar26 * uVar28 >> 0x20) +
             (ulonglong)CARRY8((longlong)iVar19 * (longlong)iVar9,uVar25) +
             (ulonglong)(CARRY8(uVar21,uVar22) || CARRY8(uVar31,uVar21 + uVar22)) +
             (ulonglong)(CARRY8(uVar13,uVar8) || CARRY8(uVar29,uVar13 + uVar8)) +
            (ulonglong)(lVar16 != 0 || (ulonglong)-lVar16 < (ulonglong)(lVar6 != 0))) - 0x4000;
  uVar32 = (uVar22 & 0xffffffff) >> 8 & 0xff;
  uVar21 = (uVar22 & 0xff) << 0x18 | (uVar30 & 0xffffffff) >> 8;
  uVar13 = uVar21 * uVar26 >> 0x20;
  iVar9 = (int)uVar32;
  uVar29 = (longlong)iVar9 * (longlong)iVar19 + uVar13;
  uVar22 = (uVar12 & 0xffffffff) * uVar26 >> 0x20;
  uVar8 = uVar21 * (uVar24 & 0xffffffff) >> 0x20;
  uVar20 = (longlong)(int)uVar12 * (longlong)iVar23;
  iVar15 = (int)uVar14;
  uVar25 = (longlong)iVar15 * (longlong)iVar19;
  iVar3 = (int)uVar21;
  uVar27 = (longlong)iVar3 * (longlong)iVar19;
  uVar18 = (longlong)iVar9 * (longlong)(int)uVar24;
  uVar30 = (longlong)iVar3 * (longlong)iVar23 + uVar29;
  uVar28 = uVar18 + uVar8;
  uVar8 = (longlong)iVar9 * (longlong)iVar4 +
          (uVar32 * (uVar24 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar18,uVar8) +
          (uVar21 * uVar2 >> 0x20) + (ulonglong)CARRY8((longlong)iVar3 * (longlong)iVar4,uVar28);
  uVar24 = uVar25 + uVar22;
  uVar31 = uVar8 >> 8 & 0xff;
  uVar8 = uVar8 * 0x1000000 & 0xff000000 |
          ((longlong)iVar3 * (longlong)iVar4 + uVar28 & 0xffffffff) >> 8;
  uVar2 = uVar27 + uVar8;
  uVar12 = (longlong)iVar15 * (longlong)iVar23 +
           (uVar14 * uVar26 >> 0x20) + (ulonglong)CARRY8(uVar25,uVar22) +
           ((uVar12 & 0xffffffff) * uVar33 >> 0x20) + (ulonglong)CARRY8(uVar20,uVar24);
  uVar22 = (ulonglong)CARRY8(uVar27,uVar8);
  uVar18 = uVar30 + uVar31 + (ulonglong)CARRY8(uVar27,uVar8);
  uVar25 = uVar12 >> 8 & 0xff;
  uVar20 = uVar12 * 0x1000000 & 0xff000000 | (uVar20 + uVar24 & 0xffffffff) >> 8;
  uVar12 = uVar2 + uVar20;
  uVar8 = (ulonglong)CARRY8(uVar2,uVar20);
  uVar2 = uVar18 + uVar25 + (ulonglong)CARRY8(uVar2,uVar20);
  uVar20 = (ulonglong)(3 < uVar12);
  uVar24 = (uVar2 - 1) + (ulonglong)(3 < uVar12);
  uVar28 = (uVar24 & 0x3fff) << 0x12 | (uVar12 - 4 & 0xffffffff) >> 0xe;
  uVar14 = (uVar24 & 0xffffffff) >> 0xe & 0xff;
  uVar22 = (longlong)iVar9 * (longlong)iVar23 +
           (uVar32 * uVar26 >> 0x20) + (ulonglong)CARRY8((longlong)iVar9 * (longlong)iVar19,uVar13)
           + (uVar21 * uVar33 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar3 * (longlong)iVar23,uVar29) +
           (ulonglong)(CARRY8(uVar31,uVar22) || CARRY8(uVar30,uVar31 + uVar22)) +
           (ulonglong)(CARRY8(uVar25,uVar8) || CARRY8(uVar18,uVar25 + uVar8)) + -1 +
           (ulonglong)(uVar20 != 0 || CARRY8(uVar2,uVar20 - 1));
  uVar20 = uVar28 * uVar28 >> 0x20;
  uVar12 = (uVar22 & 0xffff) << 10 | (uVar24 & 0xffffffff) >> 0x16;
  uVar25 = (uVar22 & 0x3fff) << 0x12 | (uVar24 & 0xffffffff) >> 0xe;
  uVar26 = (uVar22 & 0xffffffff) >> 0xe & 3;
  uVar31 = (uVar11 & 1) << 0x1f;
  iVar4 = (int)uVar14;
  iVar9 = (int)uVar28;
  uVar32 = (longlong)iVar4 * (longlong)iVar9;
  uVar30 = uVar32 + uVar20;
  iVar3 = (int)uVar12;
  uVar21 = uVar32 + uVar30;
  uVar13 = (longlong)iVar9 * (longlong)iVar3;
  uVar2 = (uVar13 & 0x7fffff) * 0x200;
  uVar18 = uVar25 + (uVar10 & 0xffff) * -0x10000;
  uVar24 = uVar18 + uVar2;
  uVar22 = (longlong)iVar9 * (longlong)iVar9;
  uVar29 = uVar28 + uVar22;
  uVar8 = (ulonglong)CARRY8(uVar28,uVar22);
  uVar22 = uVar24 + uVar21 + (ulonglong)CARRY8(uVar28,uVar22);
  uVar13 = (uVar26 - (uVar7 + (uVar25 < (uVar10 & 0xffff) * 0x10000))) +
           (((longlong)(int)uVar25 * (longlong)iVar3 + (uVar28 * uVar12 >> 0x20) & 0x7fffff) << 9 |
           (uVar13 & 0xffffffff) >> 0x17) + (ulonglong)CARRY8(uVar18,uVar2) +
           (longlong)iVar4 * (longlong)iVar4 +
           (uVar14 * uVar28 >> 0x20) * 2 + (ulonglong)CARRY8(uVar32,uVar20) +
           (ulonglong)CARRY8(uVar32,uVar30) +
           (ulonglong)(CARRY8(uVar21,uVar8) || CARRY8(uVar24,uVar21 + uVar8));
  uVar8 = (ulonglong)CARRY8(uVar28,uVar29);
  uVar12 = uVar25 + uVar22 + (ulonglong)CARRY8(uVar28,uVar29);
  lVar16 = uVar28 + uVar29 + 1;
  uVar10 = (ulonglong)(0xfffffffffffffffe < uVar28 + uVar29);
  lVar6 = uVar12 + uVar10;
  uVar20 = (uVar13 & 0xffffffff) >> 0xf & 1;
  in_r6 = uVar20 + uVar28;
  uVar8 = uVar26 + uVar13 + (ulonglong)(CARRY8(uVar22,uVar8) || CARRY8(uVar25,uVar22 + uVar8)) +
          (ulonglong)CARRY8(uVar12,uVar10) & 0xffff;
  local_80 = (int)uVar31 + -0x80000000;
  in__r7 = (int)((uVar11 & 0xffffffff) >> 1) + 0x1fff + (uint)(0x7fffffff < uVar31) & 0xffff;
  in_r5 = uVar25 + CARRY8(uVar20,uVar28) | 0x80000000;
  if ((lVar16 != 0 || uVar8 != 0) || lVar6 != 0) {
                    /* Unresolved local var: u80 tiny@[???]
                       Unresolved local var: f80 t@[???] */
    local_ac = (uint)lVar16 ^ (uint)uVar29;
    local_b0 = (uint)lVar6 ^ (uint)uVar22;
    local_b4 = (uint)uVar8 ^ (uint)uVar13 & 0xffff;
    local_b8 = 0;
    local_bc = 0;
    local_c0 = 0;
    local_c4 = 0;
    local_c8 = 0;
    local_84 = in__r7;
    pcVar5 = __addxf3(&local_a8,(compiler_rt_f80__struct_2_Abi *)0x80000000,
                      (compiler_rt_f80__struct_2_Abi *)in_r5);
    uVar22 = ZEXT48(pcVar5);
    in_r6 = (ulonglong)local_a8.mantissa._4_4_;
    in_r5 = (ulonglong)local_a8.mantissa._0_4_;
    in__r7 = (uint)local_a8.exponent;
  }
LAB_00053a68:
  *(int *)&__return_storage_ptr__->mantissa = (int)in_r5;
  __return_storage_ptr__->exponent = (u16)in__r7;
  *(int *)((int)&__return_storage_ptr__->mantissa + 4) = (int)in_r6;
  return (compiler_rt_f80__struct_2_Abi *)uVar22;
}

