
compiler_rt_f128__struct_0_Abi__struct_1 *
sqrtq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
     compiler_rt_f128__struct_0_Abi__struct_1 *x)

{
  bool bVar1;
  longlong lVar2;
  undefined4 in_register_00000018;
  undefined4 in_register_00000020;
  ulonglong uVar3;
  int iVar4;
  ulonglong in_r5;
  ulonglong in_r6;
  longlong lVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  longlong lVar13;
  ulonglong uVar14;
  int iVar17;
  uint uVar18;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  uint uVar26;
  int iVar27;
  ulonglong uVar25;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  bool bVar32;
  bool bVar33;
  bool bVar34;
  uint local_1ec;
  
  uVar3 = CONCAT44(in_register_00000020,x);
  uVar15 = CONCAT44(in_register_00000018,__return_storage_ptr__);
                    /* Unresolved local var: u128 top@[???]
                       Unresolved local var: u128 ix@[???]
                       Unresolved local var: u128 m@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} r@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} s@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} d@[???]
                       Unresolved local var: struct_{_u32,_u64,_u128_} u@[???]
                       Unresolved local var: u128 d1@[???]
                       Unresolved local var: u128 d2@[???]
                       Unresolved local var: f128 y@[???] */
  local_1ec = (uint)__return_storage_ptr__ >> 0x10;
  bVar32 = 0x7ffe < local_1ec;
  uVar11 = bVar32 - 1;
  bVar34 = true;
  uVar10 = bVar32 - 1;
  bVar33 = true;
  if (local_1ec - 0x7fff < 0xffff8002) {
    if (bVar32) goto LAB_00053a20;
LAB_00053a9c:
    bVar1 = false;
    if (bVar32) goto LAB_00053aa4;
LAB_00053a24:
    bVar1 = bVar33;
    if (uVar11 != 0xffffffff) goto LAB_00053a30;
LAB_00053ab4:
    bVar33 = false;
    if (uVar10 == 0xffffffff) goto LAB_00053ac0;
LAB_00053a38:
    if (uVar10 == 0xffffffff) goto LAB_00053a3c;
LAB_00053ac8:
    if ((uVar11 & uVar10) != 0xffffffff) goto LAB_00053ad8;
LAB_00053a48:
    if (!bVar1) goto LAB_00053a50;
LAB_00053ae4:
    if ((in_r6 == 0 && uVar3 == 0) && (in_r5 == 0 && uVar15 == 0x80000000)) goto LAB_00054568;
    if ((in_r6 == 0 && uVar3 == 0) && (in_r5 == 0 && uVar15 == 0)) goto LAB_00054568;
    uVar19 = uVar15 ^ 0x7fff0000;
    if ((in_r6 == 0 && uVar3 == 0) && (in_r5 == 0 && uVar19 == 0)) goto LAB_00054568;
    bVar33 = in_r5 != 0;
    if ((in_r5 & 0xffffffff) == 0) {
      bVar33 = in_r6 != 0;
      if ((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff0000 < __return_storage_ptr__)
      goto LAB_00053b3c;
LAB_00053b84:
      uVar15 = 0;
      lVar5 = -(ulonglong)(uVar3 == 0) - (uVar3 - 1);
      if ((uVar19 & 0xffffffff) != 0) goto LAB_00053b98;
LAB_00053b4c:
      uVar15 = uVar3 + lVar5;
      if (uVar3 == 0 && uVar19 == 0) goto LAB_00053b54;
LAB_00053ba4:
      if ((uVar15 & 0xffffffff) == 0) goto LAB_00053bb0;
LAB_00053b5c:
      uVar15 = 0x7fff8000;
      goto LAB_00054568;
    }
    if (__return_storage_ptr__ < (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff0001)
    goto LAB_00053b84;
LAB_00053b3c:
    uVar15 = 1;
    lVar5 = (1 - uVar3) - (ulonglong)(uVar3 == 0);
    if ((uVar19 & 0xffffffff) == 0) goto LAB_00053b4c;
LAB_00053b98:
    if (uVar3 != 0 || uVar19 != 0) goto LAB_00053ba4;
LAB_00053b54:
    if (bVar33) goto LAB_00053b5c;
LAB_00053bb0:
    pcVar9 = __multf3(__return_storage_ptr__,x,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r5);
    uVar15 = ZEXT48(pcVar9);
    uVar3 = uVar3 & 0xffffffff;
    local_1ec = ((uint)pcVar9 >> 0x10) - 0x70;
    bVar33 = false;
    bVar34 = true;
    if ((local_1ec & 1) == 0) goto LAB_00053c28;
LAB_00053a58:
    uVar11 = (uint)((uVar3 & 0xffffffff) << 0xe) | (uint)((in_r5 & 0xffffffff) >> 0x12);
    bVar34 = true;
    bVar32 = false;
    if (bVar33) goto LAB_00053a64;
LAB_00053c34:
    uVar10 = (uint)((in_r5 & 0xffffffff) << 0xe) | (uint)((in_r6 & 0xffffffff) >> 0x12);
    bVar33 = bVar32;
    if (!bVar32) goto LAB_00053c40;
LAB_00053a70:
    uVar8 = (uint)((in_r6 & 0xffffffff) << 0xf);
    if (bVar33) goto LAB_00053a7c;
LAB_00053c4c:
    uVar3 = (uVar15 & 0x1ffff) << 0xe | (uVar3 & 0xffffffff) >> 0x12;
  }
  else {
    bVar33 = false;
    if (!bVar32) goto LAB_00053a9c;
LAB_00053a20:
    bVar1 = true;
    if (!bVar32) goto LAB_00053a24;
LAB_00053aa4:
    if (uVar11 == 0xffffffff) goto LAB_00053ab4;
LAB_00053a30:
    bVar33 = true;
    if (uVar10 != 0xffffffff) goto LAB_00053a38;
LAB_00053ac0:
    bVar34 = false;
    if (uVar10 != 0xffffffff) goto LAB_00053ac8;
LAB_00053a3c:
    bVar34 = bVar33;
    if ((uVar11 & uVar10) == 0xffffffff) goto LAB_00053a48;
LAB_00053ad8:
    if (bVar34) goto LAB_00053ae4;
LAB_00053a50:
    bVar33 = (local_1ec & 1) == 0;
    bVar34 = bVar33;
    if (!bVar33) goto LAB_00053a58;
LAB_00053c28:
    uVar11 = (uint)((uVar3 & 0xffffffff) << 0xf) | (uint)((in_r5 & 0xffffffff) >> 0x11);
    bVar32 = bVar34;
    if (!bVar34) goto LAB_00053c34;
LAB_00053a64:
    uVar10 = (uint)((in_r5 & 0xffffffff) << 0xf) | (uint)((in_r6 & 0xffffffff) >> 0x11);
    bVar32 = false;
    bVar33 = true;
    if (bVar34) goto LAB_00053a70;
LAB_00053c40:
    uVar8 = (uint)((in_r6 & 0xffffffff) << 0xe);
    if (!bVar32) goto LAB_00053c4c;
LAB_00053a7c:
    uVar3 = (uVar15 & 0x1ffff) << 0xf | (uVar3 & 0xffffffff) >> 0x11 | 0x80000000;
  }
  lVar5 = (ulonglong)*(ushort *)(__anon_939530495 + ((uint)((uVar15 & 0xffffffff) >> 9) & 0xfe)) *
          0x10000;
  iVar4 = (int)uVar3;
  lVar5 = (lVar5 * (-((uVar3 * lVar5 >> 0x20) * lVar5 >> 0x20) - 0x40000000 & 0xffffffff) >> 0x20 &
          0x7fffffff) * 2;
  iVar27 = (int)lVar5;
  uVar26 = (int)((longlong)iVar4 * (longlong)iVar27) + (int)((ulonglong)uVar11 * lVar5 >> 0x20);
  uVar6 = (int)(uVar3 * lVar5 >> 0x20) +
          (uint)CARRY8((longlong)iVar4 * (longlong)iVar27,(ulonglong)uVar11 * lVar5 >> 0x20);
  iVar17 = (int)((longlong)(int)uVar6 * (longlong)iVar27) + (int)((ulonglong)uVar26 * lVar5 >> 0x20)
  ;
  uVar7 = -iVar17;
  uVar18 = 0xc0000000 -
           ((int)((ulonglong)uVar6 * lVar5 >> 0x20) +
            (uint)CARRY8((longlong)(int)uVar6 * (longlong)iVar27,(ulonglong)uVar26 * lVar5 >> 0x20)
           + (uint)(iVar17 != 0));
  uVar15 = (ulonglong)uVar7 * lVar5 >> 0x20;
  uVar14 = (longlong)(int)uVar18 * (longlong)iVar27 + uVar15;
  lVar2 = (uVar14 & 0x7fffffff) * 2;
  uVar19 = (ulonglong)uVar26 * (ulonglong)uVar7 >> 0x20;
  uVar12 = ((ulonglong)uVar6 * (ulonglong)uVar7 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar6 * (longlong)(int)uVar7,uVar19);
  uVar19 = ((ulonglong)uVar26 * (ulonglong)uVar18 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)uVar26 * (longlong)(int)uVar18,
                  (longlong)(int)uVar6 * (longlong)(int)uVar7 + uVar19);
  uVar20 = uVar12 + uVar19;
  uVar22 = (longlong)(int)uVar6 * (longlong)(int)uVar18 + uVar20;
  lVar13 = (uVar22 & 0x7fffffff) * 2;
  uVar28 = (((ulonglong)uVar18 * lVar5 >> 0x20) +
            (ulonglong)CARRY8((longlong)(int)uVar18 * (longlong)iVar27,uVar15) & 0x7fffffff) << 1 |
           (uVar14 & 0xffffffff) >> 0x1f;
  uVar12 = (((ulonglong)uVar6 * (ulonglong)uVar18 >> 0x20) + (ulonglong)CARRY8(uVar12,uVar19) +
            (ulonglong)CARRY8((longlong)(int)uVar6 * (longlong)(int)uVar18,uVar20) & 0x7fffffff) <<
           1 | (uVar22 & 0xffffffff) >> 0x1f;
  uVar15 = (ulonglong)(lVar13 * lVar2) >> 0x20;
  iVar17 = (int)uVar28;
  uVar19 = (longlong)(int)uVar12 * (longlong)(int)lVar2;
  uVar14 = (uVar12 * lVar2 >> 0x20) + (ulonglong)CARRY8(uVar19,uVar15);
  uVar15 = (lVar13 * uVar28 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)lVar13 * (longlong)iVar17,uVar19 + uVar15);
  uVar20 = uVar14 + uVar15;
  uVar19 = (longlong)(int)uVar12 * (longlong)iVar17;
  iVar27 = (int)uVar19 + (int)uVar20;
  uVar6 = -iVar27;
  uVar7 = 0xc0000000 -
          ((int)(uVar12 * uVar28 >> 0x20) + (uint)CARRY8(uVar14,uVar15) +
           (uint)CARRY8(uVar19,uVar20) + (uint)(iVar27 != 0));
                    /* Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 blo@[???] */
  uVar15 = lVar2 * (ulonglong)uVar6 >> 0x20;
  uVar14 = (uVar28 * uVar6 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar17 * (longlong)(int)uVar6,uVar15);
  uVar15 = (lVar2 * (ulonglong)uVar7 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)lVar2 * (longlong)(int)uVar7,
                  (longlong)iVar17 * (longlong)(int)uVar6 + uVar15);
  uVar19 = uVar14 + uVar15;
  uVar12 = (longlong)iVar17 * (longlong)(int)uVar7 + uVar19;
  lVar5 = (uVar12 & 0x7fffffff) * 2;
  uVar25 = ((uVar28 * uVar7 >> 0x20) + (ulonglong)CARRY8(uVar14,uVar15) +
            (ulonglong)CARRY8((longlong)iVar17 * (longlong)(int)uVar7,uVar19) & 0x7fffffff) << 1 |
           (uVar12 & 0xffffffff) >> 0x1f;
  uVar15 = lVar5 * (ulonglong)uVar11 >> 0x20;
  iVar17 = (int)uVar25;
  iVar27 = (int)lVar5;
  uVar19 = (longlong)iVar17 * (longlong)(int)uVar11 + uVar15;
  uVar23 = (uVar25 * uVar11 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar17 * (longlong)(int)uVar11,uVar15);
  uVar12 = (longlong)iVar27 * (longlong)iVar4 + uVar19;
  uVar14 = (lVar5 * uVar3 >> 0x20) + (ulonglong)CARRY8((longlong)iVar27 * (longlong)iVar4,uVar19);
  uVar20 = uVar23 + uVar14;
  uVar22 = (longlong)iVar17 * (longlong)iVar4 + uVar20;
  uVar15 = lVar5 * (ulonglong)uVar8 >> 0x20;
  uVar28 = (uVar25 * uVar8 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar17 * (longlong)(int)uVar8,uVar15);
  uVar15 = (lVar5 * (ulonglong)uVar10 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)iVar27 * (longlong)(int)uVar10,
                  (longlong)iVar17 * (longlong)(int)uVar8 + uVar15);
  uVar29 = uVar28 + uVar15;
  uVar24 = (ulonglong)(uint)((int)((longlong)iVar17 * (longlong)(int)uVar10) + (int)uVar29);
  uVar19 = (longlong)iVar27 * (longlong)(int)uVar11;
  uVar28 = (ulonglong)
           ((int)(uVar25 * uVar10 >> 0x20) + (uint)CARRY8(uVar28,uVar15) +
           (uint)CARRY8((longlong)iVar17 * (longlong)(int)uVar10,uVar29));
  uVar30 = uVar24 + uVar19;
  uVar15 = (ulonglong)CARRY8(uVar24,uVar19);
  bVar33 = CARRY8(uVar12,uVar15) || CARRY8(uVar28,uVar12 + uVar15);
  uVar29 = uVar28 + uVar12 + (ulonglong)CARRY8(uVar24,uVar19);
                    /* Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 alo@[???]
                       Unresolved local var: u128 ahi@[???]
                       Unresolved local var: u128 blo@[???] */
  uVar6 = (int)uVar22 + (uint)bVar33;
  uVar7 = (int)(uVar25 * uVar3 >> 0x20) + (uint)CARRY8(uVar23,uVar14) +
          (uint)CARRY8((longlong)iVar17 * (longlong)iVar4,uVar20) +
          (uint)CARRY8(uVar22,(ulonglong)bVar33);
  iVar4 = (int)uVar29;
  uVar15 = (ulonglong)uVar6 * lVar5 >> 0x20;
  uVar3 = (longlong)(int)uVar7 * (longlong)iVar27 + uVar15;
  uVar14 = ((ulonglong)uVar7 * lVar5 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar7 * (longlong)iVar27,uVar15);
  uVar23 = (longlong)(int)uVar6 * (longlong)iVar17 + uVar3;
  uVar12 = (uVar6 * uVar25 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar6 * (longlong)iVar17,uVar3);
  uVar20 = uVar14 + uVar12;
  uVar22 = (longlong)(int)uVar7 * (longlong)iVar17 + uVar20;
  uVar15 = (uVar30 & 0xffffffff) * lVar5 >> 0x20;
  uVar3 = ((uVar29 & 0xffffffff) * lVar5 >> 0x20) +
          (ulonglong)CARRY8((longlong)iVar4 * (longlong)iVar27,uVar15);
  uVar15 = ((uVar30 & 0xffffffff) * uVar25 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)uVar30 * (longlong)iVar17,
                  (longlong)iVar4 * (longlong)iVar27 + uVar15);
  uVar19 = uVar3 + uVar15;
  uVar28 = (ulonglong)
           ((int)((uVar29 & 0xffffffff) * uVar25 >> 0x20) + (uint)CARRY8(uVar3,uVar15) +
           (uint)CARRY8((longlong)iVar4 * (longlong)iVar17,uVar19));
  uVar19 = (ulonglong)(uint)((int)((longlong)iVar4 * (longlong)iVar17) + (int)uVar19);
  uVar3 = (longlong)(int)uVar6 * (longlong)iVar27;
  lVar5 = uVar3 + uVar19;
  uVar15 = (ulonglong)CARRY8(uVar3,uVar19);
  bVar34 = CARRY8(uVar28,uVar15) || CARRY8(uVar23,uVar28 + uVar15);
  lVar2 = uVar23 + uVar28 + (ulonglong)CARRY8(uVar3,uVar19);
  lVar13 = uVar22 + bVar34;
  uVar15 = -lVar5;
                    /* Unresolved local var: u128 bhi@[???]
                       Unresolved local var: u128 blo@[???]
                       Unresolved local var: u128 alo@[???]
                       Unresolved local var: u128 ahi@[???] */
  uVar19 = (uVar15 & 0xffffffff) * (ulonglong)uVar6 >> 0x20;
  bVar33 = (ulonglong)-lVar2 < (ulonglong)(lVar5 != 0);
  uVar16 = -((ulonglong)(lVar5 != 0) + lVar2);
  uVar11 = -((uint)(lVar2 != 0 || bVar33) + (int)lVar13);
  uVar10 = 0xc0000000 -
           ((int)(uVar7 * uVar25 >> 0x20) + (uint)CARRY8(uVar14,uVar12) +
            (uint)CARRY8((longlong)(int)uVar7 * (longlong)iVar17,uVar20) +
            (uint)CARRY8(uVar22,(ulonglong)bVar34) +
           (uint)(lVar13 != 0 || (ulonglong)-lVar13 < (ulonglong)(lVar2 != 0 || bVar33)));
  uVar3 = (ulonglong)uVar11 * (ulonglong)uVar6 >> 0x20;
  uVar12 = (longlong)(int)uVar10 * (longlong)(int)uVar6 + uVar3;
  uVar25 = ((ulonglong)uVar10 * (ulonglong)uVar6 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar10 * (longlong)(int)uVar6,uVar3);
  uVar14 = (longlong)(int)uVar11 * (longlong)(int)uVar7 + uVar12;
  uVar28 = ((ulonglong)uVar11 * (ulonglong)uVar7 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar11 * (longlong)(int)uVar7,uVar12);
  uVar23 = uVar25 + uVar28;
  uVar24 = (longlong)(int)uVar10 * (longlong)(int)uVar7 + uVar23;
  uVar3 = (ulonglong)uVar11 * (uVar30 & 0xffffffff) >> 0x20;
  uVar12 = (longlong)(int)uVar10 * (longlong)(int)uVar30;
  uVar20 = ((ulonglong)uVar10 * (uVar30 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar12,uVar3);
  uVar3 = ((ulonglong)uVar11 * (uVar29 & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8((longlong)(int)uVar11 * (longlong)iVar4,uVar12 + uVar3);
  uVar12 = uVar20 + uVar3;
  uVar22 = (longlong)(int)uVar16 * (longlong)(int)uVar7;
  uVar31 = (ulonglong)
           ((int)((ulonglong)uVar10 * (uVar29 & 0xffffffff) >> 0x20) + (uint)CARRY8(uVar20,uVar3) +
           (uint)CARRY8((longlong)(int)uVar10 * (longlong)iVar4,uVar12));
  uVar29 = (longlong)(int)uVar16 * (longlong)(int)uVar6;
  uVar3 = (ulonglong)(uint)((int)((longlong)(int)uVar10 * (longlong)iVar4) + (int)uVar12);
  uVar21 = ((uVar16 & 0xffffffff) * (ulonglong)uVar6 >> 0x20) + (ulonglong)CARRY8(uVar29,uVar19);
  uVar20 = (longlong)(int)uVar11 * (longlong)(int)uVar6;
  uVar30 = ((uVar15 & 0xffffffff) * (ulonglong)uVar7 >> 0x20) +
           (ulonglong)CARRY8((ulonglong)((int)uVar15 * uVar7),uVar29 + uVar19);
  uVar29 = uVar21 + uVar30;
  uVar12 = uVar20 + uVar3;
  uVar15 = (ulonglong)CARRY8(uVar20,uVar3);
  bVar33 = CARRY8(uVar31,uVar15) || CARRY8(uVar14,uVar31 + uVar15);
  uVar19 = uVar14 + uVar31 + (ulonglong)CARRY8(uVar20,uVar3);
  uVar20 = (ulonglong)(uint)((int)uVar22 + (int)uVar29);
  uVar3 = uVar24 + bVar33;
  uVar22 = (ulonglong)
           ((int)((uVar16 & 0xffffffff) * (ulonglong)uVar7 >> 0x20) + (uint)CARRY8(uVar21,uVar30) +
           (uint)CARRY8(uVar22,uVar29));
  uVar14 = uVar12 + uVar20;
  uVar15 = (ulonglong)CARRY8(uVar12,uVar20);
  bVar34 = CARRY8(uVar22,uVar15) || CARRY8(uVar19,uVar22 + uVar15);
  uVar19 = uVar19 + uVar22 + (ulonglong)CARRY8(uVar12,uVar20);
  uVar20 = uVar3 + bVar34;
  uVar15 = (ulonglong)(3 < uVar14);
  bVar32 = uVar15 != 0 || CARRY8(uVar19,uVar15 - 1);
  uVar19 = (uVar19 - 1) + (ulonglong)(3 < uVar14);
  uVar15 = (ulonglong)bVar32;
  uVar12 = (uVar20 - 1) + (ulonglong)bVar32;
  uVar22 = (uVar19 & 0x1fff) << 0x13 | (uVar14 - 4 & 0xffffffff) >> 0xd;
  uVar15 = ((ulonglong)uVar10 * (ulonglong)uVar7 >> 0x20) + (ulonglong)CARRY8(uVar25,uVar28) +
           (ulonglong)CARRY8((longlong)(int)uVar10 * (longlong)(int)uVar7,uVar23) +
           (ulonglong)CARRY8(uVar24,(ulonglong)bVar33) + (ulonglong)CARRY8(uVar3,(ulonglong)bVar34)
           + -1 + (ulonglong)(uVar15 != 0 || CARRY8(uVar20,uVar15 - 1));
  uVar28 = (uVar12 & 0x1fff) << 0x13 | (uVar19 & 0xffffffff) >> 0xd;
  uVar24 = (uVar15 & 0x1fff) << 0x13 | (uVar12 & 0xffffffff) >> 0xd;
  uVar14 = (uVar15 & 0xffffffff) >> 0xd;
  iVar27 = (int)uVar22;
  iVar17 = (int)uVar24;
  iVar4 = (int)uVar28;
  uVar16 = (longlong)iVar17 * (longlong)iVar27;
  uVar15 = uVar22 * uVar22 >> 0x20;
  uVar20 = (longlong)iVar4 * (longlong)iVar27;
  uVar19 = uVar20 + uVar15;
  uVar3 = uVar28 * uVar22 >> 0x20;
  uVar30 = uVar3 + CARRY8(uVar20,uVar15);
  uVar12 = uVar20 + uVar19;
  uVar3 = uVar3 + CARRY8(uVar20,uVar19);
  uVar23 = uVar30 + uVar3;
  uVar25 = (longlong)iVar4 * (longlong)iVar4 + uVar23;
  uVar21 = uVar25 + uVar16 * 2;
  uVar19 = (longlong)iVar27 * (longlong)iVar27;
  uVar20 = uVar19 + uVar22;
  uVar15 = (ulonglong)CARRY8(uVar19,uVar22);
  bVar33 = CARRY8(uVar28,uVar15) || CARRY8(uVar12,uVar28 + uVar15);
  uVar19 = uVar12 + uVar28 + (ulonglong)CARRY8(uVar19,uVar22);
  uVar15 = (ulonglong)bVar33;
  uVar29 = uVar21 + uVar24 + (ulonglong)bVar33;
  uVar16 = (uVar28 * uVar28 >> 0x20) + (ulonglong)CARRY8(uVar30,uVar3) +
           (ulonglong)CARRY8((longlong)iVar4 * (longlong)iVar4,uVar23) +
           (uVar24 * uVar22 >> 0x20) * 2 + (longlong)iVar17 * (longlong)iVar4 * 2 +
           (longlong)(int)uVar14 * (longlong)iVar27 * 2 + (ulonglong)CARRY8(uVar16,uVar16) +
           (ulonglong)CARRY8(uVar25,uVar16 * 2) + ((ulonglong)uVar8 & 0x3fffffff) * -4 + uVar14 +
           (ulonglong)(CARRY8(uVar24,uVar15) || CARRY8(uVar21,uVar24 + uVar15));
  uVar15 = (ulonglong)CARRY8(uVar22,uVar20);
  bVar33 = CARRY8(uVar19,uVar15) || CARRY8(uVar28,uVar19 + uVar15);
  uVar23 = uVar28 + uVar19 + (ulonglong)CARRY8(uVar22,uVar20);
  uVar3 = (ulonglong)bVar33;
  uVar25 = uVar24 + uVar29 + (ulonglong)bVar33;
  uVar19 = (ulonglong)(0xfffffffffffffffe < uVar22 + uVar20);
  uVar12 = (ulonglong)CARRY8(uVar23,uVar19);
  bVar33 = CARRY8((uVar16 & 0xffffffff) >> 0x1f,uVar22);
  bVar34 = CARRY8(uVar28,(ulonglong)bVar33);
  pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
           ((int)uVar14 + (uint)CARRY8(uVar24,(ulonglong)bVar34) & 0xffff |
           local_1ec * 0x8000 + 0x1fff8000 & 0xffff0000);
  uVar15 = ZEXT48(pcVar9);
  if ((uVar22 + uVar20 != 0xffffffffffffffff || uVar25 + uVar12 != 0) ||
      (uVar23 + uVar19 != 0 ||
      uVar14 + uVar16 + (ulonglong)(CARRY8(uVar29,uVar3) || CARRY8(uVar24,uVar29 + uVar3)) +
      (ulonglong)CARRY8(uVar25,uVar12) != 0)) {
                    /* Unresolved local var: u128 tiny@[???]
                       Unresolved local var: f128 t@[???] */
    pcVar9 = __addtf3(pcVar9,(compiler_rt_f128__struct_0_Abi__struct_1 *)(iVar17 + (uint)bVar34),
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)(iVar4 + (uint)bVar33));
    uVar15 = ZEXT48(pcVar9);
  }
LAB_00054568:
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar15;
}

