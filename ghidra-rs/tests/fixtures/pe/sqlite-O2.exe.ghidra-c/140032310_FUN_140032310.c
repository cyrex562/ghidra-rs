
void FUN_140032310(longlong param_1,uint param_2)

{
  undefined8 *puVar1;
  longlong *plVar2;
  code *pcVar3;
  int iVar4;
  longlong lVar5;
  
  puVar1 = *(undefined8 **)(param_1 + 0x240);
  if (puVar1 == (undefined8 *)0x0) {
    return;
  }
  *(undefined8 *)(param_1 + 0x240) = 0;
  if (0 < *(int *)(param_1 + 0x21c)) {
    lVar5 = 0;
    do {
      plVar2 = (longlong *)puVar1[lVar5];
      if (((longlong *)plVar2[2] != (longlong *)0x0) &&
         (pcVar3 = *(code **)(*(longlong *)plVar2[2] + (ulonglong)param_2), pcVar3 != (code *)0x0))
      {
        (*pcVar3)();
      }
      *(undefined4 *)(plVar2 + 4) = 0;
      FUN_140030100(plVar2);
      lVar5 = lVar5 + 1;
    } while (lVar5 < *(int *)(param_1 + 0x21c));
  }
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)puVar1);
    goto LAB_140032410;
  }
  if (puVar1 < *(undefined8 **)(param_1 + 0x1f0)) {
    if (*(undefined8 **)(param_1 + 0x1e0) <= puVar1) {
      *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
      *(undefined8 **)(param_1 + 0x1d8) = puVar1;
      goto LAB_140032410;
    }
    if (*(undefined8 **)(param_1 + 0x1e8) <= puVar1) {
      *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
      *(undefined8 **)(param_1 + 0x1c8) = puVar1;
      goto LAB_140032410;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(puVar1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar1);
LAB_140032410:
  *(undefined4 *)(param_1 + 0x21c) = 0;
  return;
}

