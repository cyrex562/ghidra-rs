
void FUN_1400208a0(undefined8 *param_1)

{
  short *psVar1;
  ushort uVar2;
  longlong *plVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  longlong lVar6;
  
  plVar3 = (longlong *)param_1[3];
  *(int *)(plVar3 + 3) = (int)plVar3[3] + -1;
  psVar1 = (short *)((longlong)param_1 + 0x36);
  *psVar1 = *psVar1 + -1;
  if (*psVar1 != 0) {
    return;
  }
  uVar2 = *(ushort *)((longlong)param_1 + 0x34);
  if ((uVar2 & 1) != 0) {
    if (*(char *)((longlong)plVar3 + 0x2c) == '\0') {
      return;
    }
                    /* WARNING: Could not recover jumptable at 0x00014002090d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011cb10)(plVar3[8],*param_1,0,DAT_14011cb10);
    return;
  }
  puVar4 = (undefined8 *)param_1[8];
  puVar5 = (undefined8 *)plVar3[2];
  if ((undefined8 *)plVar3[2] == param_1) {
    plVar3[2] = (longlong)puVar4;
    puVar5 = puVar4;
  }
  lVar6 = param_1[7];
  if (lVar6 == 0) {
    plVar3[1] = (longlong)puVar4;
    if (puVar4 != (undefined8 *)0x0) goto LAB_140020919;
    *(undefined1 *)((longlong)plVar3 + 0x2d) = 2;
    param_1[7] = 0;
    param_1[8] = 0;
LAB_140020946:
    plVar3[1] = (longlong)param_1;
    if (*(char *)((longlong)plVar3 + 0x2c) != '\0') {
      *(undefined1 *)((longlong)plVar3 + 0x2d) = 1;
    }
  }
  else {
    *(undefined8 **)(lVar6 + 0x40) = puVar4;
    if (puVar4 == (undefined8 *)0x0) {
      param_1[8] = 0;
      param_1[7] = lVar6;
    }
    else {
LAB_140020919:
      puVar4[7] = lVar6;
      lVar6 = *plVar3;
      param_1[8] = 0;
      param_1[7] = lVar6;
      if (lVar6 == 0) goto LAB_140020946;
    }
    *(undefined8 **)(lVar6 + 0x40) = param_1;
  }
  *plVar3 = (longlong)param_1;
  if (((uVar2 & 8) == 0) && (puVar5 == (undefined8 *)0x0)) {
    plVar3[2] = (longlong)param_1;
    return;
  }
  return;
}

