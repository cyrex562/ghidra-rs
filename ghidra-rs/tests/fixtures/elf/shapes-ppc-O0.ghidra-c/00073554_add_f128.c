
/* WARNING: Type propagation algorithm not settling */

void add_f128(f128 *a,f128 *b)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  uint uVar9;
  uint uVar10;
  bool bVar11;
  ulonglong uVar12;
  undefined4 uVar14;
  ulonglong uVar13;
  int iVar15;
  f128 *in__r5;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  int iVar21;
  ulonglong uVar22;
  int iVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  longlong lVar26;
  uint uVar27;
  uint uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  longlong lVar32;
  uint local_108 [12];
  int local_d8 [8];
  int local_b8 [8];
  f128 local_98;
  f128 local_88;
  f128 local_78;
  f128 local_68;
  f128 local_58;
  f128 local_48 [4];
  
                    /* Unresolved local var: u128 aRep@[???]
                       Unresolved local var: u128 bRep@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u128 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u128 roundGuardSticky@[???]
                       Unresolved local var: u128 result@[???] */
  uVar2 = *(uint *)b;
  uVar3 = *(uint *)((int)b + 8);
  uVar24 = (ulonglong)uVar3;
  uVar18 = *(uint *)((int)b + 0xc);
  uVar31 = (ulonglong)uVar18;
  uVar30 = (ulonglong)uVar2 & 0x7fffffff;
  uVar4 = *(uint *)((int)b + 4);
  uVar22 = (ulonglong)uVar4;
  uVar5 = *(uint *)in__r5;
  uVar20 = (ulonglong)uVar5;
  bVar1 = uVar24 == 0 && uVar18 == 0;
  if (uVar22 != 0 || (uVar2 & 0x7fffffff) != 0) {
    bVar1 = (uVar30 - 0x7fff0000 & 0xffffffff) >> 0x10 < 0x8001;
  }
  uVar6 = *(uint *)((int)in__r5 + 0xc);
  uVar17 = (ulonglong)uVar6;
  uVar7 = *(uint *)((int)in__r5 + 8);
  uVar19 = (ulonglong)uVar7;
  uVar29 = (ulonglong)uVar5 & 0x7fffffff;
  uVar27 = *(uint *)((int)in__r5 + 4);
  uVar16 = (ulonglong)uVar27;
  if (bVar1) {
LAB_00073714:
    if (uVar24 == 0) {
      bVar1 = uVar18 == 0;
      if (0x7fff0000 < uVar30) goto LAB_0007385c;
LAB_0007372c:
      bVar8 = true;
      if (uVar30 == 0x7fff0000) goto LAB_0007386c;
LAB_00073738:
      if (uVar22 != 0 || uVar30 != 0x7fff0000) goto LAB_0007387c;
LAB_00073740:
      if (bVar1) goto LAB_00073888;
    }
    else {
      bVar1 = uVar3 == 0;
      if (uVar30 < 0x7fff0001) goto LAB_0007372c;
LAB_0007385c:
      bVar8 = false;
      if (uVar30 != 0x7fff0000) goto LAB_00073738;
LAB_0007386c:
      bVar8 = uVar4 == 0;
      if (uVar22 == 0 && uVar30 == 0x7fff0000) goto LAB_00073740;
LAB_0007387c:
      if (bVar8) {
LAB_00073888:
        bVar1 = true;
        if (uVar29 < 0x7fff0001) {
          if (uVar29 == 0x7fff0000) goto LAB_000738c0;
LAB_00073898:
          if (uVar19 == 0) goto LAB_000738d0;
LAB_000738a0:
          bVar8 = uVar7 == 0;
          if (uVar16 != 0 || uVar29 != 0x7fff0000) {
LAB_000738e4:
            bVar8 = bVar1;
          }
        }
        else {
          bVar1 = false;
          if (uVar29 != 0x7fff0000) goto LAB_00073898;
LAB_000738c0:
          bVar1 = uVar27 == 0;
          if (uVar19 != 0) goto LAB_000738a0;
LAB_000738d0:
          bVar8 = uVar6 == 0;
          if (uVar16 != 0 || uVar29 != 0x7fff0000) goto LAB_000738e4;
        }
        if (!bVar8) {
          in__r5 = &local_88;
          goto LAB_0007409c;
        }
        if ((uVar18 == 0 && uVar4 == 0) && (uVar24 == 0 && uVar30 == 0x7fff0000)) {
          if ((uVar6 == uVar18 && uVar27 == uVar4) &&
              (uVar7 == uVar3 && (uVar5 ^ uVar2) == 0x80000000)) {
            b = (f128 *)&__anon_939530546;
          }
          in__r5 = b;
          goto LAB_0007409c;
        }
        if ((uVar6 == 0 && uVar27 == 0) && (uVar19 == 0 && uVar29 == 0x7fff0000)) goto LAB_0007409c;
        if ((uVar18 == 0 && uVar4 == 0) && (uVar24 == 0 && (uVar2 & 0x7fffffff) == 0)) {
          if ((uVar6 == 0 && uVar27 == 0) && (uVar19 == 0 && (uVar5 & 0x7fffffff) == 0)) {
            in__r5 = &local_78;
          }
          goto LAB_0007409c;
        }
        in__r5 = b;
        if ((uVar6 == 0 && uVar27 == 0) && (uVar19 == 0 && (uVar5 & 0x7fffffff) == 0))
        goto LAB_0007409c;
        goto LAB_00073674;
      }
    }
    in__r5 = &local_98;
    goto LAB_0007409c;
  }
  uVar12 = uVar29 - 0x7fff0000;
  bVar1 = true;
  bVar8 = true;
  if ((uVar12 & 0xffffffff) < 0x80010000) {
    if (uVar17 != 0) goto LAB_0007364c;
LAB_00073620:
    if (uVar19 != 0) goto LAB_00073658;
LAB_00073628:
    if (uVar16 != 0 || uVar12 != 0xffffffff80010000) goto LAB_00073668;
LAB_00073634:
    if (bVar1) goto LAB_00073714;
  }
  else {
    bVar8 = false;
    if (uVar17 == 0) goto LAB_00073620;
LAB_0007364c:
    bVar1 = false;
    if (uVar19 == 0) goto LAB_00073628;
LAB_00073658:
    bVar1 = false;
    if (uVar16 == 0 && uVar12 == 0xffffffff80010000) goto LAB_00073634;
LAB_00073668:
    if (bVar8) goto LAB_00073714;
  }
LAB_00073674:
  bVar1 = true;
  if (uVar30 < uVar29) {
    if (uVar16 <= uVar22) goto LAB_00073774;
LAB_00073690:
    bVar8 = true;
    if (uVar29 != uVar30) goto LAB_0007377c;
LAB_00073694:
    bVar1 = bVar8;
    if (uVar19 <= uVar24) goto LAB_0007378c;
LAB_000736a0:
    bVar8 = true;
    if (uVar17 <= uVar18) goto LAB_00073798;
LAB_000736a8:
    bVar11 = true;
    if (uVar19 != uVar24) goto LAB_000737a0;
LAB_000736ac:
    bVar8 = bVar11;
    if (uVar27 != uVar4 || uVar29 != uVar30) goto LAB_000737b4;
LAB_000736bc:
    if (!bVar8) goto LAB_0007380c;
LAB_000736f4:
    uVar3 = uVar5 >> 0x10;
    uVar25 = (ulonglong)(uVar2 >> 0x10) & 0x7fff;
    uVar12 = (ulonglong)uVar5 & 0xffff;
    uVar13 = uVar31;
    uVar29 = uVar16;
    uVar31 = uVar17;
    uVar30 = uVar19;
    uVar20 = (ulonglong)uVar2;
    uVar16 = uVar22;
    uVar19 = uVar24;
    uVar18 = uVar6;
    if ((uVar3 & 0x7fff) == 0) goto LAB_00073820;
LAB_00073704:
    uVar22 = (ulonglong)uVar3 & 0x7fff;
    uVar14 = (undefined4)uVar13;
  }
  else {
    bVar1 = false;
    if (uVar22 < uVar16) goto LAB_00073690;
LAB_00073774:
    bVar8 = false;
    if (uVar29 == uVar30) goto LAB_00073694;
LAB_0007377c:
    if (uVar24 < uVar19) goto LAB_000736a0;
LAB_0007378c:
    bVar8 = false;
    if (uVar18 < uVar17) goto LAB_000736a8;
LAB_00073798:
    bVar11 = false;
    if (uVar19 == uVar24) goto LAB_000736ac;
LAB_000737a0:
    if (uVar27 == uVar4 && uVar29 == uVar30) goto LAB_000736bc;
LAB_000737b4:
    if (bVar1) goto LAB_000736f4;
LAB_0007380c:
    uVar3 = uVar2 >> 0x10;
    uVar25 = (ulonglong)(uVar5 >> 0x10) & 0x7fff;
    uVar12 = (ulonglong)uVar2 & 0xffff;
    uVar13 = uVar17;
    uVar29 = uVar22;
    uVar30 = uVar24;
    if ((uVar3 & 0x7fff) != 0) goto LAB_00073704;
LAB_00073820:
    uVar14 = (undefined4)uVar13;
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    if (uVar12 == 0) {
      lVar26 = LZCOUNT((int)uVar29) + 0x20;
      if (uVar30 == 0) goto LAB_00073964;
LAB_00073838:
      lVar32 = LZCOUNT((int)uVar30);
      if (uVar29 == 0 && uVar12 == 0) goto LAB_00073974;
    }
    else {
      lVar26 = LZCOUNT((int)uVar12);
      if (uVar30 != 0) goto LAB_00073838;
LAB_00073964:
      lVar32 = LZCOUNT(uVar18) + 0x20;
      if (uVar29 == 0 && uVar12 == 0) {
LAB_00073974:
        lVar26 = lVar32 + 0x40;
      }
    }
    uVar31 = lVar26 - 0xf;
    uVar6 = (uint)uVar31 & 0x1f;
    uVar27 = 0x20 - uVar6;
    uVar7 = (uint)((uVar31 & 0xffffffff) >> 3) & 0xc;
    uVar22 = 1 - (uVar31 & 0xff);
    uVar3 = *(uint *)((int)local_b8 + uVar7 + 0xc);
    uVar18 = *(uint *)((int)local_b8 + uVar7 + 8);
    uVar4 = *(uint *)((int)local_b8 + uVar7 + 4);
    uVar31 = (ulonglong)(uVar3 << uVar6);
    uVar30 = (ulonglong)(uVar18 << uVar6 | uVar3 >> (uVar27 & 0x3f));
    uVar29 = (ulonglong)(uVar4 << uVar6 | uVar18 >> (uVar27 & 0x3f));
    uVar12 = (ulonglong)(*(int *)((int)local_b8 + uVar7) << uVar6 | uVar4 >> (uVar27 & 0x3f));
  }
  uVar20 = uVar20 & 0xffff;
  if (uVar25 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    if (uVar20 == 0) {
      lVar26 = LZCOUNT((int)uVar16) + 0x20;
      if (uVar19 == 0) goto LAB_00073a30;
LAB_00073a14:
      lVar32 = LZCOUNT((int)uVar19);
      if (uVar16 == 0 && uVar20 == 0) goto LAB_00073a40;
    }
    else {
      lVar26 = LZCOUNT((int)uVar20);
      if (uVar19 != 0) goto LAB_00073a14;
LAB_00073a30:
      lVar32 = LZCOUNT(uVar14) + 0x20;
      if (uVar16 == 0 && uVar20 == 0) {
LAB_00073a40:
        lVar26 = lVar32 + 0x40;
      }
    }
    uVar20 = lVar26 - 0xf;
    uVar7 = (uint)((uVar20 & 0xffffffff) >> 3) & 0xc;
    uVar6 = (uint)uVar20 & 0x1f;
    uVar27 = 0x20 - uVar6;
    uVar3 = *(uint *)((int)local_d8 + uVar7 + 0xc);
    uVar18 = *(uint *)((int)local_d8 + uVar7 + 8);
    uVar25 = 1 - (uVar20 & 0xff);
    uVar4 = *(uint *)((int)local_d8 + uVar7 + 4);
    uVar13 = (ulonglong)(uVar3 << uVar6);
    uVar19 = (ulonglong)(uVar18 << uVar6 | uVar3 >> (uVar27 & 0x3f));
    uVar16 = (ulonglong)(uVar4 << uVar6 | uVar18 >> (uVar27 & 0x3f));
    uVar20 = (ulonglong)(*(int *)((int)local_d8 + uVar7) << uVar6 | uVar4 >> (uVar27 & 0x3f));
  }
  iVar15 = (int)uVar22;
  uVar17 = (uVar16 & 0x1fffffff) << 3 | uVar19 >> 0x1d;
  uVar24 = (uVar13 & 0x1fffffff) << 3;
  uVar19 = (uVar19 & 0x1fffffff) << 3 | uVar13 >> 0x1d;
  uVar20 = (uVar20 & 0x1fffffff) << 3 | uVar16 >> 0x1d | 0x80000;
  if ((uVar22 & 0xffffffff) != (uVar25 & 0xffffffff)) {
    uVar22 = uVar22 - uVar25;
    if ((uVar22 & 0xffffffff) < 0x80) {
                    /* Unresolved local var: u128 sticky@[???] */
      uVar10 = (uint)((-uVar22 & 0xffffffff) >> 3) & 0xc;
      uVar27 = (uint)-uVar22 & 0x1f;
      uVar3 = *(uint *)((int)local_108 + uVar10 + 0x18);
      uVar18 = *(uint *)((int)local_108 + uVar10 + 0x14);
      uVar4 = *(uint *)((int)local_108 + uVar10 + 0x1c);
      iVar21 = -((uint)((uVar22 & 0xffffffff) >> 3) & 0xc);
      uVar6 = *(uint *)((int)local_108 + iVar21 + 8);
      uVar7 = *(uint *)((int)local_108 + iVar21 + 4);
      uVar9 = (uint)uVar22 & 0x1f;
      uVar28 = 0x20 - uVar9;
      uVar19 = (ulonglong)(uVar7 << (uVar28 & 0x3f) | uVar6 >> uVar9);
      uVar17 = (ulonglong)(*(uint *)((int)local_108 + iVar21) << (uVar28 & 0x3f) | uVar7 >> uVar9);
      uVar20 = (ulonglong)(*(uint *)((int)local_108 + iVar21) >> uVar9);
      uVar24 = (ulonglong)
               (uVar6 << (uVar28 & 0x3f) | *(uint *)((int)local_108 + iVar21 + 0xc) >> uVar9) |
               (ulonglong)
               ((uVar4 << uVar27 != 0 ||
                (uVar18 << uVar27 != 0 || uVar3 >> (0x20 - uVar27 & 0x3f) != 0)) ||
               ((uVar3 | *(uint *)((int)local_108 + uVar10 + 0x10)) << uVar27 != 0 ||
               (uVar4 | uVar18) >> (0x20 - uVar27 & 0x3f) != 0));
    }
    else {
      uVar24 = 1;
      uVar20 = 0;
      uVar17 = 0;
      uVar19 = 0;
    }
  }
  uVar16 = (uVar29 & 0x1fffffff) << 3 | uVar30 >> 0x1d;
  uVar30 = (uVar30 & 0x1fffffff) << 3 | uVar31 >> 0x1d;
  uVar31 = (uVar31 & 0x1fffffff) * 8;
  uVar22 = (uVar12 & 0x1fffffff) << 3 | uVar29 >> 0x1d | 0x80000;
  if ((int)(uVar5 ^ uVar2) < 0) {
    bVar1 = uVar30 - uVar19 < (ulonglong)(uVar31 < uVar24);
    uVar29 = uVar30 - (uVar19 + (uVar31 < uVar24));
    lVar26 = uVar16 - (uVar17 + (uVar30 < uVar19 || bVar1));
    uVar12 = uVar22 - (uVar20 + (uVar16 < uVar17 ||
                                uVar16 - uVar17 < (ulonglong)(uVar30 < uVar19 || bVar1)));
    if ((uVar31 == uVar24 && uVar16 == uVar17) && (uVar30 == uVar19 && uVar22 == uVar20)) {
      in__r5 = (f128 *)&__anon_939529726;
      goto LAB_0007409c;
    }
    uVar20 = uVar12 & 0xffffffff;
    bVar1 = true;
    if (uVar20 < 0x80000) {
      bVar1 = false;
      if (uVar20 == 0x80000) goto LAB_00073cc0;
LAB_00073d30:
      if (lVar26 == 0 && uVar12 == 0x80000) goto LAB_00073d4c;
    }
    else {
      if (uVar20 != 0x80000) goto LAB_00073d30;
LAB_00073cc0:
      bVar1 = true;
      if (lVar26 == 0 && uVar12 == 0x80000) goto LAB_00073d4c;
    }
    if (bVar1) goto LAB_00073d4c;
                    /* Unresolved local var: i32 shift@[???] */
    if ((uVar12 & 0xffffffff) == 0) {
      iVar21 = (int)LZCOUNT((int)lVar26) + 0x20;
      if ((uVar29 & 0xffffffff) == 0) goto LAB_00073dbc;
LAB_00073cec:
      iVar23 = (int)LZCOUNT((int)uVar29);
    }
    else {
      iVar21 = (int)LZCOUNT((int)uVar12);
      if ((uVar29 & 0xffffffff) != 0) goto LAB_00073cec;
LAB_00073dbc:
      iVar23 = (int)LZCOUNT((int)uVar31 - (int)uVar24) + 0x20;
    }
    if (lVar26 == 0 && uVar12 == 0) {
      iVar21 = iVar23 + 0x40;
    }
    iVar15 = iVar15 - (iVar21 + -0xc);
  }
  else {
    uVar31 = (ulonglong)
             (CARRY8(uVar30,(ulonglong)CARRY8(uVar24,uVar31)) ||
             CARRY8(uVar19,uVar30 + CARRY8(uVar24,uVar31)));
    if ((uVar20 + uVar22 + (ulonglong)(CARRY8(uVar16,uVar31) || CARRY8(uVar17,uVar16 + uVar31)) &
        0x100000) != 0) {
                    /* Unresolved local var: u128 sticky@[???] */
      iVar15 = iVar15 + 1;
    }
LAB_00073d4c:
    if (0x7ffe < iVar15) {
      in__r5 = &local_68;
      goto LAB_0007409c;
    }
  }
  if (iVar15 < 1) {
    in__r5 = &local_58;
  }
  else {
    in__r5 = local_48;
  }
LAB_0007409c:
  uVar2 = *(uint *)((int)in__r5 + 8);
  *(uint *)((int)a + 0xc) = *(uint *)((int)in__r5 + 0xc);
  uVar3 = *(uint *)((int)in__r5 + 4);
  uVar18 = *(uint *)in__r5;
  *(uint *)((int)a + 8) = uVar2;
  *(uint *)((int)a + 4) = uVar3;
  *(uint *)a = uVar18;
  return;
}

