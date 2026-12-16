
i32 __cmpti2(i128 *a,i128 *b)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  int iVar4;
  undefined4 in_register_00000018;
  longlong lVar5;
  undefined4 in_register_00000020;
  longlong lVar6;
  uint in__r5;
  int iVar7;
  uint in__r6;
  undefined4 in_register_00000038;
  i128 *in__r7;
  undefined4 in_register_00000040;
  i128 *in__r8;
  uint in__r9;
  int iVar8;
  uint in__r10;
  int iVar9;
  
  lVar6 = CONCAT44(in_register_00000020,b);
  lVar5 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: i32 cmp1@[???] */
  iVar7 = 1;
  if ((int)in__r7 < (int)a) {
    if (b <= in__r8) goto LAB_00082c54;
LAB_00082bc4:
    iVar8 = 1;
    if (a != in__r7) goto LAB_00082c60;
LAB_00082bcc:
    iVar7 = iVar8;
    if (in__r5 <= in__r9) goto LAB_00082c70;
LAB_00082bd8:
    iVar8 = 1;
    if (in__r6 <= in__r10) goto LAB_00082c80;
LAB_00082be4:
    iVar9 = 1;
    if (in__r5 != in__r9) goto LAB_00082c88;
LAB_00082be8:
    bVar2 = lVar6 == CONCAT44(in_register_00000040,in__r8);
    bVar3 = lVar5 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar2 && bVar3;
    if (!bVar2 || !bVar3) goto LAB_00082c9c;
LAB_00082bf8:
    iVar7 = iVar9;
    if ((int)in__r7 <= (int)a) goto LAB_00082ca8;
LAB_00082c00:
    iVar8 = 1;
    if (in__r8 <= b) goto LAB_00082cb4;
LAB_00082c08:
    iVar9 = 1;
    if (a != in__r7) goto LAB_00082cbc;
LAB_00082c0c:
    iVar8 = iVar9;
    if (in__r9 <= in__r5) goto LAB_00082cc8;
LAB_00082c14:
    iVar9 = 1;
    if (in__r10 <= in__r6) goto LAB_00082cd0;
LAB_00082c18:
    iVar4 = 1;
    if (in__r5 != in__r9) goto LAB_00082cd8;
LAB_00082c1c:
    iVar9 = iVar4;
    if (bVar1) goto LAB_00082c24;
  }
  else {
    iVar7 = 0;
    if (in__r8 < b) goto LAB_00082bc4;
LAB_00082c54:
    iVar8 = 0;
    if (a == in__r7) goto LAB_00082bcc;
LAB_00082c60:
    if (in__r9 < in__r5) goto LAB_00082bd8;
LAB_00082c70:
    iVar8 = 0;
    if (in__r10 < in__r6) goto LAB_00082be4;
LAB_00082c80:
    iVar9 = 0;
    if (in__r5 == in__r9) goto LAB_00082be8;
LAB_00082c88:
    bVar2 = lVar6 == CONCAT44(in_register_00000040,in__r8);
    bVar3 = lVar5 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar2 && bVar3;
    iVar9 = iVar8;
    if (bVar2 && bVar3) goto LAB_00082bf8;
LAB_00082c9c:
    if ((int)in__r7 > (int)a) goto LAB_00082c00;
LAB_00082ca8:
    iVar8 = 0;
    if (b < in__r8) goto LAB_00082c08;
LAB_00082cb4:
    iVar9 = 0;
    if (a == in__r7) goto LAB_00082c0c;
LAB_00082cbc:
    if (in__r5 < in__r9) goto LAB_00082c14;
LAB_00082cc8:
    iVar9 = 0;
    if (in__r6 < in__r10) goto LAB_00082c18;
LAB_00082cd0:
    iVar4 = 0;
    if (in__r5 == in__r9) goto LAB_00082c1c;
LAB_00082cd8:
    if (bVar1) goto LAB_00082c24;
  }
  iVar9 = iVar8;
LAB_00082c24:
  return (iVar7 - iVar9) + 1;
}

