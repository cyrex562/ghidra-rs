
/* WARNING: Type propagation algorithm not settling */

compiler_rt_comparef_Order
__cmptf2(compiler_rt_f128__struct_0_Abi__struct_1 *a,compiler_rt_f128__struct_0_Abi__struct_1 *b)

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
  pcVar13 = &__anon_939538868;
  if (!bVar10) {
    uVar7 = (uint)in__r7 & 0x7fffffff;
    bVar10 = CONCAT44(in_register_00000040,in__r8) != 0;
    if (uVar7 != 0x7fff0000) {
      bVar10 = 0x7fff0000 < uVar7;
    }
    lVar2 = CONCAT44(in_register_00000050,in__r10);
    if (in__r9 == 0) {
      if (!(CONCAT44(in_register_00000040,in__r8) != 0 || uVar7 != 0x7fff0000)) goto LAB_00074438;
LAB_00074450:
      if (bVar10) goto LAB_000745ac;
    }
    else {
      lVar2 = CONCAT44(in_register_00000048,in__r9);
      if (!(CONCAT44(in_register_00000040,in__r8) == 0 && uVar7 == 0x7fff0000)) goto LAB_00074450;
LAB_00074438:
      if (lVar2 != 0) goto LAB_000745ac;
    }
    if (((CONCAT44(in_register_00000050,in__r10) != 0 || CONCAT44(in_register_00000030,in__r6) != 0)
        || (CONCAT44(in_register_00000040,in__r8) != 0 || lVar12 != 0)) ||
        ((in__r9 != 0 || in__r5 != 0) || (uVar7 != 0 || uVar6 != 0))) {
      if ((longlong)(CONCAT44(in_register_00000038,in__r7) & uVar11) < 0) {
        bVar10 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074604;
LAB_00074690:
          bVar3 = false;
          if (a != in__r7) goto LAB_0007460c;
LAB_0007469c:
          if (in__r9 < in__r5) goto LAB_0007461c;
LAB_000746a8:
          bVar10 = false;
          if (in__r6 <= in__r10) goto LAB_00074624;
LAB_000746b4:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_0007462c;
LAB_000746b8:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_0007463c;
LAB_000746cc:
          if (!bVar10) goto LAB_00074648;
LAB_000746d4:
          pcVar13 = &__anon_939538872;
          goto LAB_000745bc;
        }
        bVar10 = false;
        if (b <= in__r8) goto LAB_00074690;
LAB_00074604:
        bVar3 = true;
        if (a == in__r7) goto LAB_0007469c;
LAB_0007460c:
        bVar3 = bVar10;
        if (in__r5 <= in__r9) goto LAB_000746a8;
LAB_0007461c:
        bVar10 = true;
        if (in__r10 < in__r6) goto LAB_000746b4;
LAB_00074624:
        bVar1 = false;
        if (in__r5 != in__r9) goto LAB_000746b8;
LAB_0007462c:
        bVar10 = bVar1;
        bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
        bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
        bVar1 = bVar8 && bVar9;
        if (!(!bVar8 || !bVar9)) goto LAB_000746cc;
LAB_0007463c:
        if (bVar3) goto LAB_000746d4;
LAB_00074648:
        bVar3 = in__r6 < in__r10;
        bVar10 = true;
        if ((int)a >= (int)in__r7) {
          bVar10 = false;
          if (b >= in__r8) goto LAB_00074720;
LAB_00074660:
          uVar4 = true;
          if (a == in__r7) goto LAB_00074728;
LAB_00074664:
          uVar4 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00074730;
          goto joined_r0x00074670;
        }
        if (b < in__r8) goto LAB_00074660;
LAB_00074720:
        uVar4 = false;
        if (a != in__r7) goto LAB_00074664;
LAB_00074728:
        if (in__r9 > in__r5) goto joined_r0x00074670;
LAB_00074730:
        bVar10 = false;
      }
      else {
        bVar10 = true;
        if ((int)a < (int)in__r7) {
          if (b < in__r8) goto LAB_000744a4;
LAB_000744f8:
          bVar3 = false;
          if (a != in__r7) goto LAB_000744ac;
LAB_00074504:
          if (in__r5 < in__r9) goto LAB_000744bc;
LAB_00074510:
          bVar10 = false;
          if (in__r10 <= in__r6) goto LAB_000744c4;
LAB_0007451c:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_000744cc;
LAB_00074520:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_000744dc;
LAB_00074534:
          if (bVar10) goto LAB_000746d4;
        }
        else {
          bVar10 = false;
          if (in__r8 <= b) goto LAB_000744f8;
LAB_000744a4:
          bVar3 = true;
          if (a == in__r7) goto LAB_00074504;
LAB_000744ac:
          bVar3 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00074510;
LAB_000744bc:
          bVar10 = true;
          if (in__r6 < in__r10) goto LAB_0007451c;
LAB_000744c4:
          bVar1 = false;
          if (in__r5 != in__r9) goto LAB_00074520;
LAB_000744cc:
          bVar10 = bVar1;
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(!bVar8 || !bVar9)) goto LAB_00074534;
LAB_000744dc:
          if (bVar3) goto LAB_000746d4;
        }
        bVar3 = in__r10 < in__r6;
        uVar5 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074554;
LAB_000746fc:
          uVar4 = false;
        }
        else {
          uVar5 = false;
          if (in__r8 >= b) goto LAB_000746fc;
LAB_00074554:
          uVar4 = true;
        }
        if (a != in__r7) {
          uVar4 = uVar5;
        }
        if (in__r9 < in__r5) {
joined_r0x00074670:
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
        pcVar13 = &__anon_939538873;
        goto LAB_000745bc;
      }
    }
    pcVar13 = &__anon_939538870;
  }
LAB_000745ac:
  if ((pcVar13[1] & 0x1000000) == eq) {
    return gt;
  }
LAB_000745bc:
  return *pcVar13;
}

