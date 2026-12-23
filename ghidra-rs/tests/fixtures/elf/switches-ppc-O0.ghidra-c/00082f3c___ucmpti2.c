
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
    if (b <= in__r8) goto LAB_00082fec;
LAB_00082f68:
    iVar9 = 1;
    if (bVar2) goto LAB_00082ff4;
LAB_00082f6c:
    iVar8 = iVar9;
    if (in__r5 <= in__r9) goto LAB_00083004;
LAB_00082f78:
    iVar9 = 1;
    if (in__r6 <= in__r10) goto LAB_00083014;
LAB_00082f84:
    iVar10 = 1;
    if (in__r5 != in__r9) goto LAB_0008301c;
LAB_00082f88:
    bVar3 = lVar7 == CONCAT44(in_register_00000040,in__r8);
    bVar4 = lVar6 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar3 && bVar4;
    if (!bVar3 || !bVar4) goto LAB_00083030;
LAB_00082f98:
    iVar8 = iVar10;
    if (in__r7 <= a) goto LAB_0008303c;
LAB_00082fa0:
    iVar9 = 1;
    if (in__r8 <= b) goto LAB_00083048;
LAB_00082fa8:
    iVar10 = 1;
    if (bVar2) goto LAB_00083050;
LAB_00082fac:
    iVar9 = iVar10;
    if (in__r9 <= in__r5) goto LAB_0008305c;
LAB_00082fb4:
    iVar10 = 1;
    if (in__r10 <= in__r6) goto LAB_00083064;
LAB_00082fb8:
    iVar5 = 1;
    if (in__r5 != in__r9) goto LAB_0008306c;
LAB_00082fbc:
    iVar10 = iVar5;
    if (bVar1) goto LAB_00082fc4;
  }
  else {
    iVar8 = 0;
    if (in__r8 < b) goto LAB_00082f68;
LAB_00082fec:
    iVar9 = 0;
    if (!bVar2) goto LAB_00082f6c;
LAB_00082ff4:
    if (in__r9 < in__r5) goto LAB_00082f78;
LAB_00083004:
    iVar9 = 0;
    if (in__r10 < in__r6) goto LAB_00082f84;
LAB_00083014:
    iVar10 = 0;
    if (in__r5 == in__r9) goto LAB_00082f88;
LAB_0008301c:
    bVar3 = lVar7 == CONCAT44(in_register_00000040,in__r8);
    bVar4 = lVar6 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar3 && bVar4;
    iVar10 = iVar9;
    if (bVar3 && bVar4) goto LAB_00082f98;
LAB_00083030:
    if (in__r7 > a) goto LAB_00082fa0;
LAB_0008303c:
    iVar9 = 0;
    if (b < in__r8) goto LAB_00082fa8;
LAB_00083048:
    iVar10 = 0;
    if (!bVar2) goto LAB_00082fac;
LAB_00083050:
    if (in__r5 < in__r9) goto LAB_00082fb4;
LAB_0008305c:
    iVar10 = 0;
    if (in__r6 < in__r10) goto LAB_00082fb8;
LAB_00083064:
    iVar5 = 0;
    if (in__r5 == in__r9) goto LAB_00082fbc;
LAB_0008306c:
    if (bVar1) goto LAB_00082fc4;
  }
  iVar10 = iVar9;
LAB_00082fc4:
  return (iVar8 - iVar10) + 1;
}

