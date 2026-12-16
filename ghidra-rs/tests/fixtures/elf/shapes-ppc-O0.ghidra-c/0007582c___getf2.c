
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
      if (!(CONCAT44(in_register_00000040,in__r8) != 0 || uVar7 != 0x7fff0000)) goto LAB_00075908;
LAB_00075920:
      if (bVar10) goto LAB_00075a7c;
    }
    else {
      lVar2 = CONCAT44(in_register_00000048,in__r9);
      if (!(CONCAT44(in_register_00000040,in__r8) == 0 && uVar7 == 0x7fff0000)) goto LAB_00075920;
LAB_00075908:
      if (lVar2 != 0) goto LAB_00075a7c;
    }
    if (((CONCAT44(in_register_00000050,in__r10) != 0 || CONCAT44(in_register_00000030,in__r6) != 0)
        || (CONCAT44(in_register_00000040,in__r8) != 0 || lVar12 != 0)) ||
        ((in__r9 != 0 || in__r5 != 0) || (uVar7 != 0 || uVar6 != 0))) {
      if ((longlong)(CONCAT44(in_register_00000038,in__r7) & uVar11) < 0) {
        bVar10 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00075ad4;
LAB_00075b60:
          bVar3 = false;
          if (a != in__r7) goto LAB_00075adc;
LAB_00075b6c:
          if (in__r9 < in__r5) goto LAB_00075aec;
LAB_00075b78:
          bVar10 = false;
          if (in__r6 <= in__r10) goto LAB_00075af4;
LAB_00075b84:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_00075afc;
LAB_00075b88:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_00075b0c;
LAB_00075b9c:
          if (!bVar10) goto LAB_00075b18;
LAB_00075ba4:
          pcVar13 = &__anon_939538872;
          goto LAB_00075a8c;
        }
        bVar10 = false;
        if (b <= in__r8) goto LAB_00075b60;
LAB_00075ad4:
        bVar3 = true;
        if (a == in__r7) goto LAB_00075b6c;
LAB_00075adc:
        bVar3 = bVar10;
        if (in__r5 <= in__r9) goto LAB_00075b78;
LAB_00075aec:
        bVar10 = true;
        if (in__r10 < in__r6) goto LAB_00075b84;
LAB_00075af4:
        bVar1 = false;
        if (in__r5 != in__r9) goto LAB_00075b88;
LAB_00075afc:
        bVar10 = bVar1;
        bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
        bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
        bVar1 = bVar8 && bVar9;
        if (!(!bVar8 || !bVar9)) goto LAB_00075b9c;
LAB_00075b0c:
        if (bVar3) goto LAB_00075ba4;
LAB_00075b18:
        bVar3 = in__r6 < in__r10;
        bVar10 = true;
        if ((int)a >= (int)in__r7) {
          bVar10 = false;
          if (b >= in__r8) goto LAB_00075bf0;
LAB_00075b30:
          uVar4 = true;
          if (a == in__r7) goto LAB_00075bf8;
LAB_00075b34:
          uVar4 = bVar10;
          if (in__r9 <= in__r5) goto LAB_00075c00;
          goto joined_r0x00075b40;
        }
        if (b < in__r8) goto LAB_00075b30;
LAB_00075bf0:
        uVar4 = false;
        if (a != in__r7) goto LAB_00075b34;
LAB_00075bf8:
        if (in__r9 > in__r5) goto joined_r0x00075b40;
LAB_00075c00:
        bVar10 = false;
      }
      else {
        bVar10 = true;
        if ((int)a < (int)in__r7) {
          if (b < in__r8) goto LAB_00075974;
LAB_000759c8:
          bVar3 = false;
          if (a != in__r7) goto LAB_0007597c;
LAB_000759d4:
          if (in__r5 < in__r9) goto LAB_0007598c;
LAB_000759e0:
          bVar10 = false;
          if (in__r10 <= in__r6) goto LAB_00075994;
LAB_000759ec:
          bVar1 = true;
          if (in__r5 == in__r9) goto LAB_0007599c;
LAB_000759f0:
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(bVar8 && bVar9)) goto LAB_000759ac;
LAB_00075a04:
          if (bVar10) goto LAB_00075ba4;
        }
        else {
          bVar10 = false;
          if (in__r8 <= b) goto LAB_000759c8;
LAB_00075974:
          bVar3 = true;
          if (a == in__r7) goto LAB_000759d4;
LAB_0007597c:
          bVar3 = bVar10;
          if (in__r9 <= in__r5) goto LAB_000759e0;
LAB_0007598c:
          bVar10 = true;
          if (in__r6 < in__r10) goto LAB_000759ec;
LAB_00075994:
          bVar1 = false;
          if (in__r5 != in__r9) goto LAB_000759f0;
LAB_0007599c:
          bVar10 = bVar1;
          bVar8 = lVar12 == CONCAT44(in_register_00000040,in__r8);
          bVar9 = uVar11 == CONCAT44(in_register_00000038,in__r7);
          bVar1 = bVar8 && bVar9;
          if (!(!bVar8 || !bVar9)) goto LAB_00075a04;
LAB_000759ac:
          if (bVar3) goto LAB_00075ba4;
        }
        bVar3 = in__r10 < in__r6;
        uVar5 = true;
        if ((int)in__r7 < (int)a) {
          if (in__r8 < b) goto LAB_00075a24;
LAB_00075bcc:
          uVar4 = false;
        }
        else {
          uVar5 = false;
          if (in__r8 >= b) goto LAB_00075bcc;
LAB_00075a24:
          uVar4 = true;
        }
        if (a != in__r7) {
          uVar4 = uVar5;
        }
        if (in__r9 < in__r5) {
joined_r0x00075b40:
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
        goto LAB_00075a8c;
      }
    }
    pcVar13 = &__anon_939538870;
  }
LAB_00075a7c:
  if ((pcVar13[1] & 0x1000000) == eq) {
    return lt;
  }
LAB_00075a8c:
  return *pcVar13;
}

