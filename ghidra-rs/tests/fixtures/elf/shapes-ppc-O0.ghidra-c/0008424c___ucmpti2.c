
i32 __ucmpti2(u128 *a,u128 *b)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  int iVar5;
  undefined4 in_register_00000018;
  longlong lVar6;
  undefined4 in_register_00000020;
  longlong lVar7;
  uint in__r5;
  int iVar8;
  uint in__r6;
  undefined4 in_register_00000038;
  u128 *in__r7;
  undefined4 in_register_00000040;
  u128 *in__r8;
  uint in__r9;
  int iVar9;
  uint in__r10;
  int iVar10;
  
  lVar7 = CONCAT44(in_register_00000020,b);
  lVar6 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: i32 cmp1@[???] */
  bVar2 = a != in__r7;
  iVar8 = 1;
  if (in__r7 < a) {
    if (b <= in__r8) goto LAB_000842fc;
LAB_00084278:
    iVar9 = 1;
    if (bVar2) goto LAB_00084304;
LAB_0008427c:
    iVar8 = iVar9;
    if (in__r5 <= in__r9) goto LAB_00084314;
LAB_00084288:
    iVar9 = 1;
    if (in__r6 <= in__r10) goto LAB_00084324;
LAB_00084294:
    iVar10 = 1;
    if (in__r5 != in__r9) goto LAB_0008432c;
LAB_00084298:
    bVar3 = lVar7 == CONCAT44(in_register_00000040,in__r8);
    bVar4 = lVar6 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar3 && bVar4;
    if (!bVar3 || !bVar4) goto LAB_00084340;
LAB_000842a8:
    iVar8 = iVar10;
    if (in__r7 <= a) goto LAB_0008434c;
LAB_000842b0:
    iVar9 = 1;
    if (in__r8 <= b) goto LAB_00084358;
LAB_000842b8:
    iVar10 = 1;
    if (bVar2) goto LAB_00084360;
LAB_000842bc:
    iVar9 = iVar10;
    if (in__r9 <= in__r5) goto LAB_0008436c;
LAB_000842c4:
    iVar10 = 1;
    if (in__r10 <= in__r6) goto LAB_00084374;
LAB_000842c8:
    iVar5 = 1;
    if (in__r5 != in__r9) goto LAB_0008437c;
LAB_000842cc:
    iVar10 = iVar5;
    if (bVar1) goto LAB_000842d4;
  }
  else {
    iVar8 = 0;
    if (in__r8 < b) goto LAB_00084278;
LAB_000842fc:
    iVar9 = 0;
    if (!bVar2) goto LAB_0008427c;
LAB_00084304:
    if (in__r9 < in__r5) goto LAB_00084288;
LAB_00084314:
    iVar9 = 0;
    if (in__r10 < in__r6) goto LAB_00084294;
LAB_00084324:
    iVar10 = 0;
    if (in__r5 == in__r9) goto LAB_00084298;
LAB_0008432c:
    bVar3 = lVar7 == CONCAT44(in_register_00000040,in__r8);
    bVar4 = lVar6 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar3 && bVar4;
    iVar10 = iVar9;
    if (bVar3 && bVar4) goto LAB_000842a8;
LAB_00084340:
    if (in__r7 > a) goto LAB_000842b0;
LAB_0008434c:
    iVar9 = 0;
    if (b < in__r8) goto LAB_000842b8;
LAB_00084358:
    iVar10 = 0;
    if (!bVar2) goto LAB_000842bc;
LAB_00084360:
    if (in__r5 < in__r9) goto LAB_000842c4;
LAB_0008436c:
    iVar10 = 0;
    if (in__r6 < in__r10) goto LAB_000842c8;
LAB_00084374:
    iVar5 = 0;
    if (in__r5 == in__r9) goto LAB_000842cc;
LAB_0008437c:
    if (bVar1) goto LAB_000842d4;
  }
  iVar10 = iVar9;
LAB_000842d4:
  return (iVar8 - iVar10) + 1;
}

