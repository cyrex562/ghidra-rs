
longlong FUN_140008520(undefined8 param_1,char *param_2)

{
  longlong *plVar1;
  int iVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined **ppuVar5;
  longlong lVar6;
  
  if (param_2 == (char *)0x0) {
    lVar6 = -1;
  }
  else {
    ppuVar5 = &PTR_s_AreFileApisANSI_14011c000;
    lVar6 = 0;
    do {
      iVar2 = strcmp(param_2,*ppuVar5);
      if (iVar2 == 0) goto LAB_140008562;
      lVar6 = lVar6 + 1;
      ppuVar5 = ppuVar5 + 3;
    } while (lVar6 != 0x4f);
    lVar6 = 0x4f;
LAB_140008562:
    lVar6 = (longlong)(int)lVar6;
  }
  lVar3 = lVar6 + -0x50;
  plVar1 = &DAT_14011c020 + lVar6 * 3;
  do {
    plVar4 = plVar1;
    lVar3 = lVar3 + 1;
    if (lVar3 == 0) {
      return 0;
    }
    plVar1 = plVar4 + 3;
  } while (*plVar4 == 0);
  return plVar4[-1];
}

