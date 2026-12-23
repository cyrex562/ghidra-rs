
uint FUN_14000ce70(longlong *param_1,undefined8 param_2,longlong param_3,longlong *param_4)

{
  longlong *plVar1;
  longlong *plVar2;
  int iVar3;
  undefined *puVar4;
  
  plVar1 = (longlong *)*param_1;
  FUN_140030430(param_1,param_2,param_3,param_4);
  if (*(int *)((longlong)param_1 + 0x34) < 0) {
    if ((*(uint *)(param_1 + 7) != 0) && ((*(byte *)(param_1 + 0x1a) & 3) != 0)) {
      puVar4 = &DAT_1400fd3c2;
      if (param_1[0x16] == 0) {
        puVar4 = (undefined *)0x0;
      }
      FUN_14000a390(plVar1,*(uint *)(param_1 + 7),(longlong)puVar4);
    }
  }
  else {
    if ((plVar1[0x32] == 0) && (param_1[0x16] == 0)) {
      *(int *)(plVar1 + 10) = (int)param_1[7];
    }
    else {
      FUN_140030b60(param_1);
    }
    if ((*(uint *)(param_1 + 0x1a) & 0x20) != 0) {
      *(uint *)(param_1 + 0x1a) = *(uint *)(param_1 + 0x1a) & 0xfffffffc | 1;
    }
  }
  plVar2 = (longlong *)param_1[0x16];
  if (plVar2 == (longlong *)0x0) goto LAB_14000cf6d;
  if (plVar1 == (longlong *)0x0) {
LAB_14000cf36:
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(plVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(plVar2);
  }
  else if (plVar1[0x60] == 0) {
    if ((longlong *)plVar1[0x3e] <= plVar2) goto LAB_14000cf36;
    if (plVar2 < (longlong *)plVar1[0x3c]) {
      if (plVar2 < (longlong *)plVar1[0x3d]) goto LAB_14000cf36;
      *plVar2 = plVar1[0x39];
      plVar1[0x39] = (longlong)plVar2;
    }
    else {
      *plVar2 = plVar1[0x3b];
      plVar1[0x3b] = (longlong)plVar2;
    }
  }
  else {
    FUN_14001cf80((longlong)plVar1,(ulonglong)plVar2);
  }
  param_1[0x16] = 0;
LAB_14000cf6d:
  param_1[0x15] = 0;
  *(undefined4 *)((longlong)param_1 + 0x24) = 0x48fa9f76;
  return *(uint *)((longlong)plVar1 + 0x54) & *(uint *)(param_1 + 7);
}

