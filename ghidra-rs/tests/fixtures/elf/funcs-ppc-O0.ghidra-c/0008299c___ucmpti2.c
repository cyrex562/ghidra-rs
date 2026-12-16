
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
    if (b <= in__r8) goto LAB_00082a4c;
LAB_000829c8:
    iVar9 = 1;
    if (bVar2) goto LAB_00082a54;
LAB_000829cc:
    iVar8 = iVar9;
    if (in__r5 <= in__r9) goto LAB_00082a64;
LAB_000829d8:
    iVar9 = 1;
    if (in__r6 <= in__r10) goto LAB_00082a74;
LAB_000829e4:
    iVar10 = 1;
    if (in__r5 != in__r9) goto LAB_00082a7c;
LAB_000829e8:
    bVar3 = lVar7 == CONCAT44(in_register_00000040,in__r8);
    bVar4 = lVar6 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar3 && bVar4;
    if (!bVar3 || !bVar4) goto LAB_00082a90;
LAB_000829f8:
    iVar8 = iVar10;
    if (in__r7 <= a) goto LAB_00082a9c;
LAB_00082a00:
    iVar9 = 1;
    if (in__r8 <= b) goto LAB_00082aa8;
LAB_00082a08:
    iVar10 = 1;
    if (bVar2) goto LAB_00082ab0;
LAB_00082a0c:
    iVar9 = iVar10;
    if (in__r9 <= in__r5) goto LAB_00082abc;
LAB_00082a14:
    iVar10 = 1;
    if (in__r10 <= in__r6) goto LAB_00082ac4;
LAB_00082a18:
    iVar5 = 1;
    if (in__r5 != in__r9) goto LAB_00082acc;
LAB_00082a1c:
    iVar10 = iVar5;
    if (bVar1) goto LAB_00082a24;
  }
  else {
    iVar8 = 0;
    if (in__r8 < b) goto LAB_000829c8;
LAB_00082a4c:
    iVar9 = 0;
    if (!bVar2) goto LAB_000829cc;
LAB_00082a54:
    if (in__r9 < in__r5) goto LAB_000829d8;
LAB_00082a64:
    iVar9 = 0;
    if (in__r10 < in__r6) goto LAB_000829e4;
LAB_00082a74:
    iVar10 = 0;
    if (in__r5 == in__r9) goto LAB_000829e8;
LAB_00082a7c:
    bVar3 = lVar7 == CONCAT44(in_register_00000040,in__r8);
    bVar4 = lVar6 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar3 && bVar4;
    iVar10 = iVar9;
    if (bVar3 && bVar4) goto LAB_000829f8;
LAB_00082a90:
    if (in__r7 > a) goto LAB_00082a00;
LAB_00082a9c:
    iVar9 = 0;
    if (b < in__r8) goto LAB_00082a08;
LAB_00082aa8:
    iVar10 = 0;
    if (!bVar2) goto LAB_00082a0c;
LAB_00082ab0:
    if (in__r5 < in__r9) goto LAB_00082a14;
LAB_00082abc:
    iVar10 = 0;
    if (in__r6 < in__r10) goto LAB_00082a18;
LAB_00082ac4:
    iVar5 = 0;
    if (in__r5 == in__r9) goto LAB_00082a1c;
LAB_00082acc:
    if (bVar1) goto LAB_00082a24;
  }
  iVar10 = iVar9;
LAB_00082a24:
  return (iVar8 - iVar10) + 1;
}

