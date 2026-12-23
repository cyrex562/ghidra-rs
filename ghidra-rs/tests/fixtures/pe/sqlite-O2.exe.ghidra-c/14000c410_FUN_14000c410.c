
uint FUN_14000c410(longlong *param_1)

{
  longlong *plVar1;
  longlong *plVar2;
  int iVar3;
  longlong *plVar4;
  longlong *plVar5;
  uint uVar6;
  
  if (param_1 == (longlong *)0x0) {
    uVar6 = 0;
  }
  else {
    plVar1 = (longlong *)param_1[4];
    plVar5 = (longlong *)param_1[5];
    plVar2 = (longlong *)plVar5[1];
    plVar2[1] = *plVar5;
    if (*param_1 != 0) {
      *(int *)(plVar5 + 3) = (int)plVar5[3] + -1;
    }
    if (*(int *)((longlong)param_1 + 0x3c) != 0) {
      plVar5 = (longlong *)(*plVar2 + 0x70);
      do {
        plVar4 = plVar5;
        plVar2 = (longlong *)*plVar4;
        plVar5 = plVar2 + 8;
      } while (plVar2 != param_1);
      *plVar4 = param_1[8];
    }
    FUN_14000c500((longlong *)param_1[1],0,0);
    uVar6 = 0;
    if (*(uint *)(param_1 + 6) != 0x65) {
      uVar6 = *(uint *)(param_1 + 6);
    }
    plVar5 = (longlong *)*param_1;
    if (plVar5 != (longlong *)0x0) {
      *(uint *)(plVar5 + 10) = uVar6;
      if ((uVar6 != 0) || (plVar5[0x32] != 0)) {
        FUN_140020a40(plVar5,uVar6);
        plVar5 = (longlong *)*param_1;
      }
      FUN_14000c5e0(plVar5);
      if (*param_1 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(param_1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(param_1);
      }
    }
    FUN_14000c5e0(plVar1);
  }
  return uVar6;
}

