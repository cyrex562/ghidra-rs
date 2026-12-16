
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
    if (b <= in__r8) goto LAB_00084504;
LAB_00084474:
    iVar8 = 1;
    if (a != in__r7) goto LAB_00084510;
LAB_0008447c:
    iVar7 = iVar8;
    if (in__r5 <= in__r9) goto LAB_00084520;
LAB_00084488:
    iVar8 = 1;
    if (in__r6 <= in__r10) goto LAB_00084530;
LAB_00084494:
    iVar9 = 1;
    if (in__r5 != in__r9) goto LAB_00084538;
LAB_00084498:
    bVar2 = lVar6 == CONCAT44(in_register_00000040,in__r8);
    bVar3 = lVar5 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar2 && bVar3;
    if (!bVar2 || !bVar3) goto LAB_0008454c;
LAB_000844a8:
    iVar7 = iVar9;
    if ((int)in__r7 <= (int)a) goto LAB_00084558;
LAB_000844b0:
    iVar8 = 1;
    if (in__r8 <= b) goto LAB_00084564;
LAB_000844b8:
    iVar9 = 1;
    if (a != in__r7) goto LAB_0008456c;
LAB_000844bc:
    iVar8 = iVar9;
    if (in__r9 <= in__r5) goto LAB_00084578;
LAB_000844c4:
    iVar9 = 1;
    if (in__r10 <= in__r6) goto LAB_00084580;
LAB_000844c8:
    iVar4 = 1;
    if (in__r5 != in__r9) goto LAB_00084588;
LAB_000844cc:
    iVar9 = iVar4;
    if (bVar1) goto LAB_000844d4;
  }
  else {
    iVar7 = 0;
    if (in__r8 < b) goto LAB_00084474;
LAB_00084504:
    iVar8 = 0;
    if (a == in__r7) goto LAB_0008447c;
LAB_00084510:
    if (in__r9 < in__r5) goto LAB_00084488;
LAB_00084520:
    iVar8 = 0;
    if (in__r10 < in__r6) goto LAB_00084494;
LAB_00084530:
    iVar9 = 0;
    if (in__r5 == in__r9) goto LAB_00084498;
LAB_00084538:
    bVar2 = lVar6 == CONCAT44(in_register_00000040,in__r8);
    bVar3 = lVar5 == CONCAT44(in_register_00000038,in__r7);
    bVar1 = bVar2 && bVar3;
    iVar9 = iVar8;
    if (bVar2 && bVar3) goto LAB_000844a8;
LAB_0008454c:
    if ((int)in__r7 > (int)a) goto LAB_000844b0;
LAB_00084558:
    iVar8 = 0;
    if (b < in__r8) goto LAB_000844b8;
LAB_00084564:
    iVar9 = 0;
    if (a == in__r7) goto LAB_000844bc;
LAB_0008456c:
    if (in__r5 < in__r9) goto LAB_000844c4;
LAB_00084578:
    iVar9 = 0;
    if (in__r6 < in__r10) goto LAB_000844c8;
LAB_00084580:
    iVar4 = 0;
    if (in__r5 == in__r9) goto LAB_000844cc;
LAB_00084588:
    if (bVar1) goto LAB_000844d4;
  }
  iVar9 = iVar8;
LAB_000844d4:
  return (iVar7 - iVar9) + 1;
}

