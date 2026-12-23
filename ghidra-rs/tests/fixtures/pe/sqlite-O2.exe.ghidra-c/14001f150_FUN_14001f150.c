
undefined8 FUN_14001f150(longlong param_1,int param_2)

{
  int *piVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong *plVar5;
  int iVar6;
  longlong *plVar7;
  
  plVar2 = *(longlong **)(param_1 + 0x28);
  if (plVar2 != (longlong *)0x0) {
    lVar3 = *plVar2;
    plVar5 = (longlong *)(lVar3 + 0x90);
    do {
      plVar7 = plVar5;
      plVar4 = (longlong *)*plVar7;
      plVar5 = plVar4 + 1;
    } while (plVar4 != plVar2);
    *plVar7 = plVar2[1];
    if (DAT_14011ca28 != 0) {
      iVar6 = (*DAT_14011ca60)(plVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(plVar2);
    *(undefined8 *)(param_1 + 0x28) = 0;
    piVar1 = (int *)(lVar3 + 0x8c);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      FUN_140020300(*(longlong *)(param_1 + 8),param_2);
    }
  }
  return 0;
}

