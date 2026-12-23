
/* WARNING: Type propagation algorithm not settling */

compiler_rt_comparef_Order
__getf2(compiler_rt_f128__struct_0_Abi__struct_1 *a,compiler_rt_f128__struct_0_Abi__struct_1 *b)

{
  bool bVar1;
  longlong lVar2;
  bool bVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  bool bVar9;
  bool bVar10;
  undefined4 in_register_00000018;
  ulonglong uVar11;
  undefined4 in_register_00000020;
  longlong lVar12;
  uint in__r5;
  undefined4 in_register_00000030;
  uint in__r6;
  undefined4 in_register_00000038;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r7;
  undefined4 in_register_00000040;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r8;
  undefined4 in_register_00000048;
  uint in__r9;
  undefined4 in_register_00000050;
  uint in__r10;
  compiler_rt_comparef_Order *pcVar13;
  
  lVar12 = CONCAT44(in_register_00000020,b);
  uVar11 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar6 = (uint)a & 0x7fffffff;
  bVar10 = CONCAT44(in_register_00000030,in__r6) != 0;
  if (in__r5 != 0) {
    bVar10 = in__r5 != 0;
  }
  bVar3 = lVar12 != 0;
  if ((uVar6 ^ 0x7fff0000) != 0) {
    bVar3 = 0x7fff0000 < uVar6;
  }
  if (lVar12 != 0 || (uVar6 ^ 0x7fff0000) != 0) {
    bVar10 = bVar3;
  }
  pcVar13 = &__anon_637548980;
  if (!bVar10) {
    uVar7 = (uint)in__r7 & 0x7fffffff;
    bVar10 = CONCAT44(in_register_00000040,in__r8) != 0;
    if (uVar7 != 0x7fff0000) {
      bVar10 = 0x7fff0000 < uVar7;
    }
    lVar2 = CONCAT44(in_register_00000050,in__r10);
    if (in__r9 == 0) {
      if (!(CONCAT44(in_register_00000040,in__r8) != 0 || uVar7 != 0x7fff0000)) goto LAB_000745f8;
LAB_00074610:
      if (bVar10) goto LAB_0007476c;
    }
    else {
      lVar2 = CONCAT44(in_register_00000048,in__r9);
      if (!(CONCAT44(in_register_00000040,in__r8) == 0 && uVar7 == 0x7fff0000)) goto LAB_00074610;
LAB_000745f8:
      if (lVar2 != 0) goto LAB_0007476c;
    }
    if (((CONCAT44(in_register_00000050,in__r10) != 0 || CONCAT44(in_register_00000030,in__r6) != 0)
        || (CONCAT44(in_register_00000040,in__r8) != 0 || lVar12 != 0)) ||
        ((in__r9 != 0 || in__r5 != 0) || (uVar7 != 0 || uVar6 != 0))) {
      if ((longlong)(CONCAT44(in_register_00000038,in__r7) & uVar11) < 0) {
        bVar10 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_000747c4;
LAB_00074850:
          bVar3 = false;
          if (a != in__r7) goto LAB_000747cc;
LAB_0007485c:
          if (in__r9 < in__r5) goto LAB_000747dc;
LAB_00074868:
          bVar10 = false;
          if (in__r6 <= in__r10) goto LAB_000747e4;
LAB_00074874:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_000747ec;
LAB_00074878:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_000747fc;
LAB_0007488c:
          if (!bVar10) goto LAB_00074808;
LAB_00074894:
          pcVar13 = &__anon_637548984;
          goto LAB_0007477c;
        }
        bVar10 = false;
        if (b <= in__r8) goto LAB_00074850;
LAB_000747c4:
        bVar3 = true;
        if (a == in__r7) goto LAB_0007485c;
LAB_000747cc:
        bVar3 = bVar10;
        if (in__r5 <= in__r9) goto LAB_00074868;
LAB_000747dc:
        bVar10 = true;
        if (in__r10 < in__r6) goto LAB_00074874;
LAB_000747e4:
        bVar1 = false;
        if (in__r5 != in__r9) goto LAB_00074878;
LAB_000747ec:
        bVar10 = bVar1;
        bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
        bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
        bVar1 = bVar8 && bVar9;
        if (!(!bVar8 || !bVar9)) goto LAB_0007488c;
LAB_000747fc:
        if (bVar3) goto LAB_00074894;
LAB_00074808:
        bVar3 = in__r6 < in__r10;
        bVar10 = true;
        if ((int)a >= (int)in__r7) {
          bVar10 = false;
          if (b >= in__r8) goto LAB_000748e0;
LAB_00074820:
          uVar4 = true;
          if (a == in__r7) goto LAB_000748e8;
LAB_00074824:
          uVar4 = bVar10;
          if (in__r9 <= in__r5) goto LAB_000748f0;
          goto joined_r0x00074830;
        }
        if (b < in__r8) goto LAB_00074820;
LAB_000748e0:
        uVar4 = false;
        if (a != in__r7) goto LAB_00074824;
LAB_000748e8:
        if (in__r9 > in__r5) goto joined_r0x00074830;
LAB_000748f0:
        bVar10 = false;
      }
      else {
        bVar10 = true;
        if ((int)a < (int)in__r7) {
          if (b < in__r8) goto LAB_00074664;
LAB_000746b8:
          bVar3 = false;
          if (a != in__r7) goto LAB_0007466c;
LAB_000746c4:
          if (in__r5 < in__r9) goto LAB_0007467c;
LAB_000746d0:
          bVar10 = false;
          if (in__r10 <= in__r6) goto LAB_00074684;
LAB_000746dc:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_0007468c;
LAB_000746e0:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_0007469c;
LAB_000746f4:
          if (bVar10) goto LAB_00074894;
        }
        else {
          bVar10 = false;
          if (in__r8 <= b) goto LAB_000746b8;
LAB_00074664:
          bVar3 = true;
          if (a == in__r7) goto LAB_000746c4;
LAB_0007466c:
          bVar3 = bVar10;
          if (in__r9 <= in__r5) goto LAB_000746d0;
LAB_0007467c:
          bVar10 = true;
          if (in__r6 < in__r10) goto LAB_000746dc;
LAB_00074684:
          bVar1 = false;
          if (in__r5 != in__r9) goto LAB_000746e0;
LAB_0007468c:
          bVar10 = bVar1;
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(!bVar8 || !bVar9)) goto LAB_000746f4;
LAB_0007469c:
          if (bVar3) goto LAB_00074894;
        }
        bVar3 = in__r10 < in__r6;
        uVar5 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074714;
LAB_000748bc:
          uVar4 = false;
        }
        else {
          uVar5 = false;
          if (in__r8 >= b) goto LAB_000748bc;
LAB_00074714:
          uVar4 = true;
        }
        if (a != in__r7) {
          uVar4 = uVar5;
        }
        if (in__r9 < in__r5) {
joined_r0x00074830:
          bVar10 = true;
        }
        else {
          bVar10 = false;
        }
      }
      if (in__r5 == in__r9) {
        bVar10 = bVar3;
      }
      if (!bVar1) {
        bVar10 = (bool)uVar4;
      }
      if (bVar10) {
        pcVar13 = &__anon_637548985;
        goto LAB_0007477c;
      }
    }
    pcVar13 = &__anon_637548982;
  }
LAB_0007476c:
  if ((pcVar13[1] & 0x1000000) == eq) {
    return lt;
  }
LAB_0007477c:
  return *pcVar13;
}

