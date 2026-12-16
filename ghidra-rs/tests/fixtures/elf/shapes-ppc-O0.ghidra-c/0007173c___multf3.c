
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

compiler_rt_f128__struct_0_Abi__struct_1 *
__multf3(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
        compiler_rt_f128__struct_0_Abi__struct_1 *a,compiler_rt_f128__struct_0_Abi__struct_1 *b)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar9;
  ulonglong uVar8;
  uint *puVar10;
  undefined1 *puVar11;
  undefined4 in_register_00000020;
  undefined4 in_register_00000028;
  int iVar13;
  ulonglong uVar12;
  ulonglong in_r6;
  ulonglong uVar14;
  ulonglong uVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar16;
  uint in__r7;
  ulonglong in_r8;
  ulonglong uVar17;
  ulonglong uVar18;
  uint uVar19;
  ulonglong in_r9;
  ulonglong uVar20;
  ulonglong in_r10;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  longlong lVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  ulonglong uVar32;
  int iVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  longlong lVar38;
  int iVar41;
  ulonglong uVar39;
  longlong lVar40;
  ulonglong uVar42;
  int iVar43;
  ulonglong uVar44;
  int iVar45;
  int iVar46;
  uint uVar47;
  bool bVar48;
  bool bVar49;
  bool bVar50;
  bool bVar51;
  bool bVar52;
  int local_2f8;
  undefined1 local_2d8 [32];
  undefined1 local_2b8 [32];
  uint local_298 [8];
  uint local_278 [6];
  undefined1 local_260 [40];
  uint local_238 [8];
  uint local_218 [84];
  int local_c8 [24];
  int local_68 [26];
  
  uVar12 = CONCAT44(in_register_00000028,b);
  uVar26 = CONCAT44(in_register_00000020,a);
                    /* Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u128 productHi@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u128 productLo@[???]
                       Unresolved local var: u128 result@[???] */
  uVar35 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  uVar34 = in__r7 >> 0x10 & 0x7fff;
  uVar44 = ZEXT48(__return_storage_ptr__) & 0xffff;
  uVar9 = in__r7 & 0xffff;
  if ((uVar35 - 0x7fff < 0xffff8002) || (uVar34 - 0x7fff < 0xffff8002)) {
    uVar36 = (uint)__return_storage_ptr__ & 0x7fffffff;
    lVar40 = LZCOUNT(b);
    pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
    lVar38 = LZCOUNT(pcVar16);
    if (b != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
      pcVar16 = b;
    }
    bVar49 = pcVar16 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    bVar48 = uVar36 < 0x7fff0001;
    if ((uVar36 ^ 0x7fff0000) == 0) {
      bVar48 = a == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      if (uVar26 != 0) goto LAB_00071cfc;
    }
    else if (uVar26 != 0 || (uVar36 ^ 0x7fff0000) != 0) {
LAB_00071cfc:
      bVar49 = bVar48;
    }
    if (!bVar49) {
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)__return_storage_ptr__ | 0x8000);
    }
    uVar37 = in__r7 & 0x7fffffff;
    bVar48 = true;
    if (uVar37 < 0x7fff0001) {
      if (uVar37 != 0x7fff0000) goto LAB_00071d84;
LAB_00071d20:
      bVar48 = (int)in_r8 == 0;
      if ((in_r9 & 0xffffffff) == 0) goto LAB_00071d30;
LAB_00071d8c:
      bVar49 = (int)in_r9 == 0;
      if (in_r8 != 0 || uVar37 != 0x7fff0000) goto LAB_00071d44;
    }
    else {
      bVar48 = false;
      if (uVar37 == 0x7fff0000) goto LAB_00071d20;
LAB_00071d84:
      if ((in_r9 & 0xffffffff) != 0) goto LAB_00071d8c;
LAB_00071d30:
      bVar49 = (int)in_r10 == 0;
      if (in_r8 != 0 || uVar37 != 0x7fff0000) {
LAB_00071d44:
        bVar49 = bVar48;
      }
    }
    if (!bVar49) {
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)(in__r7 | 0x8000);
    }
    if ((in_r6 == 0 && uVar26 == 0) && (uVar12 == 0 && uVar36 == 0x7fff0000)) {
      if ((in_r10 == 0 && in_r8 == 0) && (in_r9 == 0 && (in__r7 & 0x7fffffff) == 0)) {
        return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff8000;
      }
      puVar11 = local_2d8;
    }
    else {
      if ((in_r10 != 0 || in_r8 != 0) || (in_r9 != 0 || uVar37 != 0x7fff0000)) {
        if ((in_r6 == 0 && uVar26 == 0) &&
            (uVar12 == 0 && ((uint)__return_storage_ptr__ & 0x7fffffff) == 0)) {
          puVar10 = local_298;
          goto LAB_000721dc;
        }
        if (!((in_r10 != 0 || in_r8 != 0) || (in_r9 != 0 || (in__r7 & 0x7fffffff) != 0))) {
          puVar10 = local_278;
          goto LAB_000721dc;
        }
        local_2f8 = 0;
        if ((uVar26 != 0 || uVar36 != 0x10000) &&
            ((uint)__return_storage_ptr__ >> 0x10 & 0x7fff) == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
          if (((uint)__return_storage_ptr__ & 0xffff) == 0) {
            lVar25 = LZCOUNT(a) + 0x20;
          }
          else {
            lVar25 = LZCOUNT((int)uVar44);
          }
          if (b == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
            lVar40 = lVar38 + 0x20;
          }
          if (uVar26 == 0 && ((uint)__return_storage_ptr__ & 0xffff) == 0) {
            lVar25 = lVar40 + 0x40;
          }
          uVar6 = (uint)(lVar25 - 0xfU);
          uVar19 = uVar6 & 0x1f;
          uVar47 = 0x20 - uVar19;
          uVar7 = (uint)((lVar25 - 0xfU & 0xffffffff) >> 3) & 0xc;
          uVar36 = *(uint *)((int)local_68 + uVar7 + 4);
          uVar3 = *(uint *)((int)local_68 + uVar7 + 8);
          uVar4 = *(uint *)((int)local_68 + uVar7 + 0xc);
          in_r6 = (ulonglong)(uVar4 << uVar19);
          uVar12 = (ulonglong)(uVar3 << uVar19 | uVar4 >> (uVar47 & 0x3f));
          uVar26 = (ulonglong)(uVar36 << uVar19 | uVar3 >> (uVar47 & 0x3f));
          local_2f8 = 1 - (uVar6 & 0xff);
          uVar44 = (ulonglong)
                   (*(int *)((int)local_68 + uVar7) << uVar19 | uVar36 >> (uVar47 & 0x3f));
        }
        if (uVar37 < 0x10000) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
          if ((in__r7 & 0xffff) == 0) {
            lVar38 = LZCOUNT((int)in_r8) + 0x20;
          }
          else {
            lVar38 = LZCOUNT(uVar9);
          }
          if ((in_r9 & 0xffffffff) == 0) {
            lVar40 = LZCOUNT((int)in_r10) + 0x20;
          }
          else {
            lVar40 = LZCOUNT((int)in_r9);
          }
          if (in_r8 == 0 && (in__r7 & 0xffff) == 0) {
            lVar38 = lVar40 + 0x40;
          }
          uVar9 = (uint)(lVar38 - 0xfU);
          uVar3 = uVar9 & 0x1f;
          uVar19 = 0x20 - uVar3;
          uVar4 = (uint)((lVar38 - 0xfU & 0xffffffff) >> 3) & 0xc;
          local_2f8 = (local_2f8 - (uVar9 & 0xff)) + 1;
          uVar9 = *(uint *)((int)local_c8 + uVar4 + 0xc);
          uVar36 = *(uint *)((int)local_c8 + uVar4 + 8);
          uVar37 = *(uint *)((int)local_c8 + uVar4 + 4);
          in_r10 = (ulonglong)(uVar9 << uVar3);
          in_r9 = (ulonglong)(uVar36 << uVar3 | uVar9 >> (uVar19 & 0x3f));
          in_r8 = (ulonglong)(uVar37 << uVar3 | uVar36 >> (uVar19 & 0x3f));
          uVar9 = *(int *)((int)local_c8 + uVar4) << uVar3 | uVar37 >> (uVar19 & 0x3f);
        }
        goto LAB_000717dc;
      }
      if ((in_r6 == 0 && uVar26 == 0) &&
          (uVar12 == 0 && ((uint)__return_storage_ptr__ & 0x7fffffff) == 0)) {
        return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff8000;
      }
      puVar11 = local_2b8;
    }
    puVar11 = puVar11 + -8;
  }
  else {
    local_2f8 = 0;
LAB_000717dc:
    lVar38 = (in_r10 & 0x1ffff) * 0x8000;
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product11@[???] */
    uVar36 = (uint)((in_r8 & 0xffffffff) << 0xf) | (uint)((in_r9 & 0xffffffff) >> 0x11);
    uVar42 = (in_r9 & 0x1ffff) << 0xf | (in_r10 & 0xffffffff) >> 0x11;
    uVar44 = uVar44 | 0x10000;
    iVar41 = (int)lVar38;
    uVar24 = lVar38 * (uVar12 & 0xffffffff) >> 0x20;
    iVar43 = (int)uVar42;
    uVar21 = uVar44 * lVar38 >> 0x20;
    uVar5 = (uVar26 & 0xffffffff) * lVar38 >> 0x20;
    uVar8 = uVar42 * (uVar12 & 0xffffffff) >> 0x20;
    uVar37 = uVar9 << 0xf | (uint)((in_r8 & 0xffffffff) >> 0x11) | 0x80000000;
    uVar9 = (uint)((ulonglong)uVar36 * (uVar12 & 0xffffffff) >> 0x20);
    iVar45 = (int)uVar44;
    uVar20 = (longlong)iVar45 * (longlong)iVar41;
    iVar33 = (int)uVar26;
    uVar31 = (longlong)iVar33 * (longlong)iVar41;
    iVar46 = (int)uVar12;
    iVar13 = (int)in_r6;
    bVar48 = CARRY8((longlong)iVar41 * (longlong)iVar46,(longlong)iVar43 * (longlong)iVar13);
    uVar29 = uVar42 * (in_r6 & 0xffffffff) >> 0x20;
    uVar1 = (ulonglong)bVar48;
    uVar2 = (ulonglong)(CARRY8(uVar29,uVar1) || CARRY8(uVar24,uVar29 + uVar1));
    uVar30 = (longlong)iVar43 * (longlong)iVar46;
    uVar39 = uVar31 + uVar30;
    uVar1 = (ulonglong)CARRY8(uVar31,uVar30);
    bVar49 = CARRY8(uVar8,uVar1) || CARRY8(uVar5,uVar8 + uVar1);
    uVar30 = uVar5 + uVar8 + (ulonglong)CARRY8(uVar31,uVar30);
    uVar8 = (longlong)(int)uVar36 * (longlong)iVar13;
    uVar5 = (ulonglong)uVar36 * (in_r6 & 0xffffffff) >> 0x20;
    uVar1 = (ulonglong)CARRY8(uVar39,uVar8);
    bVar50 = CARRY8(uVar5,uVar1) || CARRY8(uVar30,uVar5 + uVar1);
    uVar32 = uVar30 + uVar5 + (ulonglong)CARRY8(uVar39,uVar8);
    uVar30 = (ulonglong)uVar37 * (uVar26 & 0xffffffff);
    uVar31 = uVar30 >> 0x20;
    uVar27 = (longlong)iVar33 * (longlong)iVar43;
    uVar14 = uVar20 + uVar27;
    uVar5 = (uVar26 & 0xffffffff) * uVar42 >> 0x20;
    uVar1 = (ulonglong)CARRY8(uVar20,uVar27);
    uVar20 = uVar21 + uVar5 + (ulonglong)CARRY8(uVar20,uVar27);
    uVar21 = (ulonglong)(CARRY8(uVar5,uVar1) || CARRY8(uVar21,uVar5 + uVar1));
    uVar5 = (ulonglong)uVar37 * (in_r6 & 0xffffffff) >> 0x20;
    uVar27 = (longlong)(int)uVar37 * (longlong)iVar13;
    uVar15 = uVar14 + uVar27;
    uVar1 = (ulonglong)CARRY8(uVar14,uVar27);
    uVar17 = uVar20 + uVar5 + (ulonglong)CARRY8(uVar14,uVar27);
    uVar5 = (ulonglong)(CARRY8(uVar5,uVar1) || CARRY8(uVar20,uVar5 + uVar1));
    uVar28 = uVar21 + uVar5;
    uVar22 = (longlong)(int)uVar36 * (longlong)iVar46;
    uVar1 = (ulonglong)CARRY8(uVar15,uVar22);
    bVar51 = CARRY8((ulonglong)uVar9,uVar1) || CARRY8(uVar17,uVar9 + uVar1);
    uVar23 = (longlong)(int)uVar36 * (longlong)iVar45;
    uVar18 = (longlong)(int)uVar37 * (longlong)iVar33;
    uVar1 = (ulonglong)CARRY8(uVar23,uVar18);
    uVar27 = (longlong)(int)uVar36 * (longlong)iVar33;
    bVar48 = CARRY8(uVar39 + uVar8,uVar24 + uVar29 + (ulonglong)bVar48);
    uVar24 = (ulonglong)bVar48;
    bVar52 = CARRY8(uVar2,uVar24) || CARRY8(uVar32,uVar2 + uVar24);
    bVar48 = CARRY8(uVar32 + uVar2 + (ulonglong)bVar48,uVar15 + uVar22);
    uVar24 = (ulonglong)uVar36 * (uVar26 & 0xffffffff) >> 0x20;
    uVar2 = uVar44 * uVar42 >> 0x20;
    uVar29 = (longlong)iVar45 * (longlong)iVar43;
    uVar39 = (ulonglong)CARRY8((ulonglong)bVar52,(ulonglong)bVar48);
    uVar8 = (longlong)(int)uVar37 * (longlong)iVar46;
    uVar12 = (ulonglong)uVar37 * (uVar12 & 0xffffffff) >> 0x20;
    uVar42 = (ulonglong)CARRY8((ulonglong)bVar49,(ulonglong)bVar50);
    uVar20 = (ulonglong)((uint)bVar49 + (uint)bVar50);
    uVar14 = uVar8 + uVar29;
    uVar26 = (ulonglong)CARRY8(uVar8,uVar29);
    uVar29 = uVar12 + uVar2 + (ulonglong)CARRY8(uVar8,uVar29);
    uVar8 = (ulonglong)(CARRY8(uVar2,uVar26) || CARRY8(uVar12,uVar2 + uVar26));
    uVar32 = uVar14 + uVar27;
    uVar26 = (ulonglong)CARRY8(uVar14,uVar27);
    uVar27 = uVar29 + uVar24 + (ulonglong)CARRY8(uVar14,uVar27);
    uVar29 = (ulonglong)(CARRY8(uVar24,uVar26) || CARRY8(uVar29,uVar24 + uVar26));
    uVar14 = uVar8 + uVar29;
    uVar2 = uVar14 + uVar37 * iVar45;
    uVar24 = (ulonglong)(uint)((int)uVar23 + (int)uVar18);
    uVar18 = (ulonglong)
             ((int)(uVar36 * uVar44 >> 0x20) + (int)(uVar30 >> 0x20) + (uint)CARRY8(uVar23,uVar18));
    uVar26 = (ulonglong)CARRY8(uVar27,uVar24);
    uVar23 = uVar2 + uVar18 + (ulonglong)CARRY8(uVar27,uVar24);
    uVar30 = uVar32 + uVar20;
    uVar12 = (ulonglong)CARRY8(uVar32,uVar20);
    bVar49 = CARRY8(uVar42,uVar12) || CARRY8(uVar27 + uVar24,uVar42 + uVar12);
    uVar20 = uVar27 + uVar24 + uVar42 + (ulonglong)CARRY8(uVar32,uVar20);
    uVar27 = uVar23 + bVar49;
    uVar32 = (ulonglong)((int)uVar17 + uVar9 + (uint)CARRY8(uVar15,uVar22));
    uVar15 = (ulonglong)((int)uVar28 + (uint)bVar51);
    uVar12 = (ulonglong)CARRY8(uVar30,uVar32);
    bVar50 = CARRY8(uVar15,uVar12) || CARRY8(uVar20,uVar15 + uVar12);
    uVar21 = (ulonglong)((uint)CARRY8(uVar21,uVar5) + (uint)CARRY8(uVar28,(ulonglong)bVar51));
    uVar12 = (ulonglong)bVar50;
    uVar24 = (ulonglong)CARRY8(uVar30 + uVar32,(ulonglong)((uint)bVar52 + (uint)bVar48));
    local_2f8 = uVar35 + uVar34 + local_2f8;
    iVar13 = local_2f8 + -0x3fff;
    if (((uint)CARRY8(uVar8,uVar29) + (int)(uVar37 * uVar44 >> 0x20) +
         (uint)CARRY8(uVar14,(ulonglong)(uVar37 * iVar45)) +
         (uint)(CARRY8(uVar31,uVar1) || CARRY8(uVar36 * uVar44 >> 0x20,uVar31 + uVar1)) +
         (uint)(CARRY8(uVar18,uVar26) || CARRY8(uVar2,uVar18 + uVar26)) +
         (uint)CARRY8(uVar23,(ulonglong)bVar49) +
         (uint)(CARRY8(uVar21,uVar12) || CARRY8(uVar27,uVar21 + uVar12)) +
         (uint)CARRY8(uVar27 + uVar21 + (ulonglong)bVar50,
                      (ulonglong)
                      (CARRY8(uVar39,uVar24) ||
                      CARRY8(uVar20 + uVar15 + (ulonglong)CARRY8(uVar30,uVar32),uVar39 + uVar24))) &
        0x10000) != 0) {
      iVar13 = local_2f8 + -0x3ffe;
    }
    if (iVar13 < 0x7fff) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      if ((iVar13 < 1) && (0x7f < 1U - iVar13)) {
        puVar10 = local_238;
      }
      else {
        puVar10 = local_218;
      }
LAB_000721dc:
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)*puVar10;
    }
    puVar11 = local_260;
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)(*(uint *)(puVar11 + 8) | 0x7fff0000);
}

