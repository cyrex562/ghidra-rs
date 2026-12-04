
void FUN_14003ab30(longlong *param_1)

{
  longlong *plVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong *plVar5;
  undefined8 *puVar6;
  longlong lVar7;
  
  lVar7 = *param_1;
  plVar5 = (longlong *)param_1[1];
  plVar1 = param_1 + 4;
  puVar2 = (undefined8 *)(lVar7 + 0x2b0);
  puVar6 = *(undefined8 **)(lVar7 + 0x298);
  if (plVar5 == plVar1) {
    if (puVar6 != puVar2) {
      free(puVar6);
      *(undefined8 **)(lVar7 + 0x298) = puVar2;
      *(undefined8 **)(lVar7 + 0x2a0) = puVar2;
      *(longlong *)(lVar7 + 0x2a8) = lVar7 + 0x2d0;
      plVar5 = (longlong *)param_1[1];
      puVar6 = puVar2;
    }
    FUN_14000ff70(puVar6,plVar5,param_1[2] - (longlong)plVar5);
    lVar3 = param_1[1];
    *(longlong *)(lVar7 + 0x2a0) = (param_1[2] - lVar3) + *(longlong *)(lVar7 + 0x298);
    param_1[2] = lVar3;
    lVar7 = *param_1;
  }
  else {
    *(longlong **)(lVar7 + 0x298) = plVar5;
    if (puVar6 == puVar2) {
      lVar3 = param_1[3];
      *(longlong *)(lVar7 + 0x2a0) = param_1[2];
      *(longlong *)(lVar7 + 0x2a8) = lVar3;
      param_1[1] = (longlong)plVar1;
      param_1[2] = (longlong)plVar1;
      param_1[3] = (longlong)(param_1 + 8);
    }
    else {
      param_1[1] = (longlong)puVar6;
      lVar3 = *(longlong *)(lVar7 + 0x2a0);
      *(longlong *)(lVar7 + 0x2a0) = param_1[2];
      param_1[2] = lVar3;
      lVar3 = *(longlong *)(lVar7 + 0x2a8);
      *(longlong *)(lVar7 + 0x2a8) = param_1[3];
      param_1[3] = lVar3;
      param_1[2] = param_1[1];
    }
  }
  plVar4 = (longlong *)param_1[8];
  plVar5 = param_1 + 0xb;
  puVar2 = (undefined8 *)(lVar7 + 600);
  puVar6 = *(undefined8 **)(lVar7 + 0x240);
  if (plVar4 == plVar5) {
    if (puVar6 != puVar2) {
      free(puVar6);
      *(undefined8 **)(lVar7 + 0x240) = puVar2;
      *(undefined8 **)(lVar7 + 0x248) = puVar2;
      *(longlong *)(lVar7 + 0x250) = lVar7 + 0x298;
      plVar4 = (longlong *)param_1[8];
      puVar6 = puVar2;
    }
    FUN_14000ff70(puVar6,plVar4,param_1[9] - (longlong)plVar4);
    plVar4 = (longlong *)param_1[8];
    *(longlong *)(lVar7 + 0x248) = (param_1[9] - (longlong)plVar4) + *(longlong *)(lVar7 + 0x240);
  }
  else {
    *(longlong **)(lVar7 + 0x240) = plVar4;
    if (puVar6 == puVar2) {
      lVar3 = param_1[10];
      *(longlong *)(lVar7 + 0x248) = param_1[9];
      *(longlong *)(lVar7 + 0x250) = lVar3;
      param_1[8] = (longlong)plVar5;
      param_1[9] = (longlong)plVar5;
      param_1[10] = (longlong)(param_1 + 0x13);
      goto LAB_14003ad07;
    }
    param_1[8] = (longlong)puVar6;
    lVar3 = *(longlong *)(lVar7 + 0x248);
    *(longlong *)(lVar7 + 0x248) = param_1[9];
    param_1[9] = lVar3;
    lVar3 = *(longlong *)(lVar7 + 0x250);
    *(longlong *)(lVar7 + 0x250) = param_1[10];
    param_1[10] = lVar3;
    plVar4 = (longlong *)param_1[8];
  }
  param_1[9] = (longlong)plVar4;
  if (plVar4 != plVar5) {
    free(plVar4);
  }
LAB_14003ad07:
  if ((longlong *)param_1[1] == plVar1) {
    return;
  }
  free((longlong *)param_1[1]);
  return;
}

