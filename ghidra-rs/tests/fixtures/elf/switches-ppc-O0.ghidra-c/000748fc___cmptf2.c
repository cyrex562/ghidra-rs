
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
  pcVar13 = &__anon_637548980;
  if (!bVar10) {
    uVar7 = (uint)in__r7 & 0x7fffffff;
    bVar10 = CONCAT44(in_register_00000040,in__r8) != 0;
    if (uVar7 != 0x7fff0000) {
      bVar10 = 0x7fff0000 < uVar7;
    }
    lVar2 = CONCAT44(in_register_00000050,in__r10);
    if (in__r9 == 0) {
      if (!(CONCAT44(in_register_00000040,in__r8) != 0 || uVar7 != 0x7fff0000)) goto LAB_000749d8;
LAB_000749f0:
      if (bVar10) goto LAB_00074b4c;
    }
    else {
      lVar2 = CONCAT44(in_register_00000048,in__r9);
      if (!(CONCAT44(in_register_00000040,in__r8) == 0 && uVar7 == 0x7fff0000)) goto LAB_000749f0;
LAB_000749d8:
      if (lVar2 != 0) goto LAB_00074b4c;
    }
    if (((CONCAT44(in_register_00000050,in__r10) != 0 || CONCAT44(in_register_00000030,in__r6) != 0)
        || (CONCAT44(in_register_00000040,in__r8) != 0 || lVar12 != 0)) ||
        ((in__r9 != 0 || in__r5 != 0) || (uVar7 != 0 || uVar6 != 0))) {
      if ((longlong)(CONCAT44(in_register_00000038,in__r7) & uVar11) < 0) {
        bVar10 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074ba4;
LAB_00074c30:
          bVar3 = false;
          if (a != in__r7) goto LAB_00074bac;
LAB_00074c3c:
          if (in__r9 < in__r5) goto LAB_00074bbc;
LAB_00074c48:
          bVar10 = false;
          if (in__r6 <= in__r10) goto LAB_00074bc4;
LAB_00074c54:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_00074bcc;
LAB_00074c58:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_00074bdc;
LAB_00074c6c:
          if (!bVar10) goto LAB_00074be8;
LAB_00074c74:
          pcVar13 = &__anon_637548984;
          goto LAB_00074b5c;
        }
        bVar10 = false;
        if (b <= in__r8) goto LAB_00074c30;
LAB_00074ba4:
        bVar3 = true;
        if (a == in__r7) goto LAB_00074c3c;
LAB_00074bac:
        bVar3 = bVar10;
        if (in__r5 <= in__r9) goto LAB_00074c48;
LAB_00074bbc:
        bVar10 = true;
        if (in__r10 < in__r6) goto LAB_00074c54;
LAB_00074bc4:
        bVar1 = false;
        if (in__r5 != in__r9) goto LAB_00074c58;
LAB_00074bcc:
        bVar10 = bVar1;
        bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
        bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
        bVar1 = bVar8 && bVar9;
        if (!(!bVar8 || !bVar9)) goto LAB_00074c6c;
LAB_00074bdc:
        if (bVar3) goto LAB_00074c74;
LAB_00074be8:
        bVar3 = in__r6 < in__r10;
        bVar10 = true;
        if ((int)a >= (int)in__r7) {
          bVar10 = false;
          if (b >= in__r8) goto LAB_00074cc0;
LAB_00074c00:
          uVar4 = true;
          if (a == in__r7) goto LAB_00074cc8;
LAB_00074c04:
          uVar4 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00074cd0;
          goto joined_r0x00074c10;
        }
        if (b < in__r8) goto LAB_00074c00;
LAB_00074cc0:
        uVar4 = false;
        if (a != in__r7) goto LAB_00074c04;
LAB_00074cc8:
        if (in__r9 > in__r5) goto joined_r0x00074c10;
LAB_00074cd0:
        bVar10 = false;
      }
      else {
        bVar10 = true;
        if ((int)a < (int)in__r7) {
          if (b < in__r8) goto LAB_00074a44;
LAB_00074a98:
          bVar3 = false;
          if (a != in__r7) goto LAB_00074a4c;
LAB_00074aa4:
          if (in__r5 < in__r9) goto LAB_00074a5c;
LAB_00074ab0:
          bVar10 = false;
          if (in__r10 <= in__r6) goto LAB_00074a64;
LAB_00074abc:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_00074a6c;
LAB_00074ac0:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_00074a7c;
LAB_00074ad4:
          if (bVar10) goto LAB_00074c74;
        }
        else {
          bVar10 = false;
          if (in__r8 <= b) goto LAB_00074a98;
LAB_00074a44:
          bVar3 = true;
          if (a == in__r7) goto LAB_00074aa4;
LAB_00074a4c:
          bVar3 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00074ab0;
LAB_00074a5c:
          bVar10 = true;
          if (in__r6 < in__r10) goto LAB_00074abc;
LAB_00074a64:
          bVar1 = false;
          if (in__r5 != in__r9) goto LAB_00074ac0;
LAB_00074a6c:
          bVar10 = bVar1;
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(!bVar8 || !bVar9)) goto LAB_00074ad4;
LAB_00074a7c:
          if (bVar3) goto LAB_00074c74;
        }
        bVar3 = in__r10 < in__r6;
        uVar5 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00074af4;
LAB_00074c9c:
          uVar4 = false;
        }
        else {
          uVar5 = false;
          if (in__r8 >= b) goto LAB_00074c9c;
LAB_00074af4:
          uVar4 = true;
        }
        if (a != in__r7) {
          uVar4 = uVar5;
        }
        if (in__r9 < in__r5) {
joined_r0x00074c10:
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
        goto LAB_00074b5c;
      }
    }
    pcVar13 = &__anon_637548982;
  }
LAB_00074b4c:
  if ((pcVar13[1] & 0x1000000) == eq) {
    return gt;
  }
LAB_00074b5c:
  return *pcVar13;
}

