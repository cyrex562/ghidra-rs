
undefined8 FUN_1400083f0(undefined8 param_1,char *param_2,longlong param_3)

{
  int iVar1;
  undefined8 uVar2;
  longlong lVar3;
  longlong lVar4;
  
  if (param_2 == (char *)0x0) {
    lVar4 = 0x28;
    do {
      if (*(longlong *)(&UNK_14011bfe8 + lVar4) != 0) {
        *(longlong *)(&UNK_14011bfe0 + lVar4) = *(longlong *)(&UNK_14011bfe8 + lVar4);
      }
      if (*(longlong *)((longlong)&PTR_s_AreFileApisANSI_14011c000 + lVar4) != 0) {
        *(longlong *)(&UNK_14011bff8 + lVar4) =
             *(longlong *)((longlong)&PTR_s_AreFileApisANSI_14011c000 + lVar4);
      }
      lVar4 = lVar4 + 0x30;
    } while (lVar4 != 0x7a8);
LAB_1400084a9:
    uVar2 = 0;
  }
  else {
    lVar4 = 0x10;
    do {
      iVar1 = strcmp(param_2,*(char **)(&UNK_14011bff0 + lVar4));
      if (iVar1 == 0) {
        lVar3 = *(longlong *)((longlong)&PTR_s_AreFileApisANSI_14011c000 + lVar4);
        if (lVar3 == 0) {
          lVar3 = *(longlong *)(&UNK_14011bff8 + lVar4);
          *(longlong *)((longlong)&PTR_s_AreFileApisANSI_14011c000 + lVar4) = lVar3;
        }
        if (param_3 != 0) {
          lVar3 = param_3;
        }
        *(longlong *)(&UNK_14011bff8 + lVar4) = lVar3;
        goto LAB_1400084a9;
      }
      lVar4 = lVar4 + 0x18;
    } while (lVar4 != 0x790);
    uVar2 = 0xc;
  }
  return uVar2;
}

