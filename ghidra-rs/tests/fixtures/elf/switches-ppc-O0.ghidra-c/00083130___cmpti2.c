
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
    if (b <= in__r8) goto LAB_000831f4;
LAB_00083164:
    iVar8 = 1;
    if (a != in__r7) goto LAB_00083200;
LAB_0008316c:
    iVar7 = iVar8;
    if (in__r5 <= in__r9) goto LAB_00083210;
LAB_00083178:
    iVar8 = 1;
    if (in__r6 <= in__r10) goto LAB_00083220;
LAB_00083184:
    iVar9 = 1;
    if (in__r5 != in__r9) goto LAB_00083228;
LAB_00083188:
    bVar2 = lVar6 == CONCAT44(in_register_00000040,in__r8);
    bVar3 = lVar5 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar2 && bVar3;
    if (!bVar2 || !bVar3) goto LAB_0008323c;
LAB_00083198:
    iVar7 = iVar9;
    if ((int)in__r7 <= (int)a) goto LAB_00083248;
LAB_000831a0:
    iVar8 = 1;
    if (in__r8 <= b) goto LAB_00083254;
LAB_000831a8:
    iVar9 = 1;
    if (a != in__r7) goto LAB_0008325c;
LAB_000831ac:
    iVar8 = iVar9;
    if (in__r9 <= in__r5) goto LAB_00083268;
LAB_000831b4:
    iVar9 = 1;
    if (in__r10 <= in__r6) goto LAB_00083270;
LAB_000831b8:
    iVar4 = 1;
    if (in__r5 != in__r9) goto LAB_00083278;
LAB_000831bc:
    iVar9 = iVar4;
    if (bVar1) goto LAB_000831c4;
  }
  else {
    iVar7 = 0;
    if (in__r8 < b) goto LAB_00083164;
LAB_000831f4:
    iVar8 = 0;
    if (a == in__r7) goto LAB_0008316c;
LAB_00083200:
    if (in__r9 < in__r5) goto LAB_00083178;
LAB_00083210:
    iVar8 = 0;
    if (in__r10 < in__r6) goto LAB_00083184;
LAB_00083220:
    iVar9 = 0;
    if (in__r5 == in__r9) goto LAB_00083188;
LAB_00083228:
    bVar2 = lVar6 == CONCAT44(in_register_00000040,in__r8);
    bVar3 = lVar5 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar2 && bVar3;
    iVar9 = iVar8;
    if (bVar2 && bVar3) goto LAB_00083198;
LAB_0008323c:
    if ((int)in__r7 > (int)a) goto LAB_000831a0;
LAB_00083248:
    iVar8 = 0;
    if (b < in__r8) goto LAB_000831a8;
LAB_00083254:
    iVar9 = 0;
    if (a == in__r7) goto LAB_000831ac;
LAB_0008325c:
    if (in__r5 < in__r9) goto LAB_000831b4;
LAB_00083268:
    iVar9 = 0;
    if (in__r6 < in__r10) goto LAB_000831b8;
LAB_00083270:
    iVar4 = 0;
    if (in__r5 == in__r9) goto LAB_000831bc;
LAB_00083278:
    if (bVar1) goto LAB_000831c4;
  }
  iVar9 = iVar8;
LAB_000831c4:
  return (iVar7 - iVar9) + 1;
}

