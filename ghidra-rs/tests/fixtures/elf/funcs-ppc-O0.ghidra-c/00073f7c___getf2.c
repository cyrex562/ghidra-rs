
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
  pcVar13 = &__anon_939538868;
  if (!bVar10) {
    uVar7 = (uint)in__r7 & 0x7fffffff;
    bVar10 = CONCAT44(in_register_00000040,in__r8) != 0;
    if (uVar7 != 0x7fff0000) {
      bVar10 = 0x7fff0000 < uVar7;
    }
    lVar2 = CONCAT44(in_register_00000050,in__r10);
    if (in__r9 == 0) {
      if (!(CONCAT44(in_register_00000040,in__r8) != 0 || uVar7 != 0x7fff0000)) goto LAB_00074058;
LAB_00074070:
      if (bVar10) goto LAB_000741cc;
    }
    else {
      lVar2 = CONCAT44(in_register_00000048,in__r9);
      if (!(CONCAT44(in_register_00000040,in__r8) == 0 && uVar7 == 0x7fff0000)) goto LAB_00074070;
LAB_00074058:
      if (lVar2 != 0) goto LAB_000741cc;
    }
    if (((CONCAT44(in_register_00000050,in__r10) != 0 || CONCAT44(in_register_00000030,in__r6) != 0)
        || (CONCAT44(in_register_00000040,in__r8) != 0 || lVar12 != 0)) ||
        ((in__r9 != 0 || in__r5 != 0) || (uVar7 != 0 || uVar6 != 0))) {
      if ((longlong)(CONCAT44(in_register_00000038,in__r7) & uVar11) < 0) {
        bVar10 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074224;
LAB_000742b0:
          bVar3 = false;
          if (a != in__r7) goto LAB_0007422c;
LAB_000742bc:
          if (in__r9 < in__r5) goto LAB_0007423c;
LAB_000742c8:
          bVar10 = false;
          if (in__r6 <= in__r10) goto LAB_00074244;
LAB_000742d4:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_0007424c;
LAB_000742d8:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_0007425c;
LAB_000742ec:
          if (!bVar10) goto LAB_00074268;
LAB_000742f4:
          pcVar13 = &__anon_939538872;
          goto LAB_000741dc;
        }
        bVar10 = false;
        if (b <= in__r8) goto LAB_000742b0;
LAB_00074224:
        bVar3 = true;
        if (a == in__r7) goto LAB_000742bc;
LAB_0007422c:
        bVar3 = bVar10;
        if (in__r5 <= in__r9) goto LAB_000742c8;
LAB_0007423c:
        bVar10 = true;
        if (in__r10 < in__r6) goto LAB_000742d4;
LAB_00074244:
        bVar1 = false;
        if (in__r5 != in__r9) goto LAB_000742d8;
LAB_0007424c:
        bVar10 = bVar1;
        bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
        bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
        bVar1 = bVar8 && bVar9;
        if (!(!bVar8 || !bVar9)) goto LAB_000742ec;
LAB_0007425c:
        if (bVar3) goto LAB_000742f4;
LAB_00074268:
        bVar3 = in__r6 < in__r10;
        bVar10 = true;
        if ((int)a >= (int)in__r7) {
          bVar10 = false;
          if (b >= in__r8) goto LAB_00074340;
LAB_00074280:
          uVar4 = true;
          if (a == in__r7) goto LAB_00074348;
LAB_00074284:
          uVar4 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00074350;
          goto joined_r0x00074290;
        }
        if (b < in__r8) goto LAB_00074280;
LAB_00074340:
        uVar4 = false;
        if (a != in__r7) goto LAB_00074284;
LAB_00074348:
        if (in__r9 > in__r5) goto joined_r0x00074290;
LAB_00074350:
        bVar10 = false;
      }
      else {
        bVar10 = true;
        if ((int)a < (int)in__r7) {
          if (b < in__r8) goto LAB_000740c4;
LAB_00074118:
          bVar3 = false;
          if (a != in__r7) goto LAB_000740cc;
LAB_00074124:
          if (in__r5 < in__r9) goto LAB_000740dc;
LAB_00074130:
          bVar10 = false;
          if (in__r10 <= in__r6) goto LAB_000740e4;
LAB_0007413c:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_000740ec;
LAB_00074140:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_000740fc;
LAB_00074154:
          if (bVar10) goto LAB_000742f4;
        }
        else {
          bVar10 = false;
          if (in__r8 <= b) goto LAB_00074118;
LAB_000740c4:
          bVar3 = true;
          if (a == in__r7) goto LAB_00074124;
LAB_000740cc:
          bVar3 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00074130;
LAB_000740dc:
          bVar10 = true;
          if (in__r6 < in__r10) goto LAB_0007413c;
LAB_000740e4:
          bVar1 = false;
          if (in__r5 != in__r9) goto LAB_00074140;
LAB_000740ec:
          bVar10 = bVar1;
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(!bVar8 || !bVar9)) goto LAB_00074154;
LAB_000740fc:
          if (bVar3) goto LAB_000742f4;
        }
        bVar3 = in__r10 < in__r6;
        uVar5 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074174;
LAB_0007431c:
          uVar4 = false;
        }
        else {
          uVar5 = false;
          if (in__r8 >= b) goto LAB_0007431c;
LAB_00074174:
          uVar4 = true;
        }
        if (a != in__r7) {
          uVar4 = uVar5;
        }
        if (in__r9 < in__r5) {
joined_r0x00074290:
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
        goto LAB_000741dc;
      }
    }
    pcVar13 = &__anon_939538870;
  }
LAB_000741cc:
  if ((pcVar13[1] & 0x1000000) == eq) {
    return lt;
  }
LAB_000741dc:
  return *pcVar13;
}

