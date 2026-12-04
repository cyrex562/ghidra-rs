
void FUN_140039b20(longlong *param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 *puVar3;
  longlong *plVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  
  *param_1 = param_2;
  plVar4 = param_1 + 4;
  param_1[1] = (longlong)plVar4;
  param_1[2] = (longlong)plVar4;
  param_1[3] = (longlong)(param_1 + 8);
  param_1[4] = 0;
  param_1[5] = 0;
  param_1[6] = 0;
  param_1[7] = 0;
  plVar1 = param_1 + 0xb;
  param_1[8] = (longlong)plVar1;
  param_1[9] = (longlong)plVar1;
  param_1[10] = (longlong)(param_1 + 0x13);
  param_1[0xb] = 0;
  param_1[0xc] = 0;
  param_1[0xd] = 0;
  param_1[0xe] = 0;
  param_1[0xf] = 0;
  param_1[0x10] = 0;
  param_1[0x11] = 0;
  param_1[0x12] = 0;
  puVar6 = *(undefined8 **)(param_2 + 0x298);
  puVar3 = (undefined8 *)(param_2 + 0x2b0);
  if (puVar6 == puVar3) {
    FUN_14000ff70(plVar4,puVar6,*(longlong *)(param_2 + 0x2a0) - (longlong)puVar6);
    puVar3 = *(undefined8 **)(param_2 + 0x298);
    param_1[2] = (*(longlong *)(param_2 + 0x2a0) - (longlong)puVar3) + (longlong)plVar4;
    *(undefined8 **)(param_2 + 0x2a0) = puVar3;
    plVar4 = (longlong *)param_1[8];
  }
  else {
    param_1[1] = (longlong)puVar6;
    lVar2 = *(longlong *)(param_2 + 0x2a8);
    param_1[2] = *(longlong *)(param_2 + 0x2a0);
    param_1[3] = lVar2;
    *(undefined8 **)(param_2 + 0x298) = puVar3;
    *(undefined8 **)(param_2 + 0x2a0) = puVar3;
    *(longlong *)(param_2 + 0x2a8) = param_2 + 0x2d0;
    plVar4 = plVar1;
  }
  puVar5 = *(undefined8 **)(param_2 + 0x240);
  puVar6 = (undefined8 *)(param_2 + 600);
  if (puVar5 == puVar6) {
    if (plVar4 != plVar1) {
      free(plVar4);
      param_1[8] = (longlong)plVar1;
      param_1[9] = (longlong)plVar1;
      param_1[10] = (longlong)(param_1 + 0x13);
      puVar5 = *(undefined8 **)(param_2 + 0x240);
      plVar4 = plVar1;
    }
    FUN_14000ff70(plVar4,puVar5,*(longlong *)(param_2 + 0x248) - (longlong)puVar5);
    lVar2 = *(longlong *)(param_2 + 0x240);
    param_1[9] = (*(longlong *)(param_2 + 0x248) - lVar2) + param_1[8];
    *(longlong *)(param_2 + 0x248) = lVar2;
    param_2 = *param_1;
    puVar6 = *(undefined8 **)(param_2 + 0x240);
    puVar3 = *(undefined8 **)(param_2 + 0x298);
  }
  else {
    param_1[8] = (longlong)puVar5;
    if (plVar4 == plVar1) {
      lVar2 = *(longlong *)(param_2 + 0x250);
      param_1[9] = *(longlong *)(param_2 + 0x248);
      param_1[10] = lVar2;
      *(undefined8 **)(param_2 + 0x240) = puVar6;
      *(undefined8 **)(param_2 + 0x248) = puVar6;
      *(longlong *)(param_2 + 0x250) = param_2 + 0x298;
    }
    else {
      *(longlong **)(param_2 + 0x240) = plVar4;
      lVar2 = param_1[9];
      param_1[9] = *(longlong *)(param_2 + 0x248);
      *(longlong *)(param_2 + 0x248) = lVar2;
      lVar2 = param_1[10];
      param_1[10] = *(longlong *)(param_2 + 0x250);
      *(longlong *)(param_2 + 0x250) = lVar2;
      puVar6 = *(undefined8 **)(param_2 + 0x240);
      *(undefined8 **)(param_2 + 0x248) = puVar6;
    }
  }
  *(undefined8 **)(param_2 + 0x2a0) = puVar3;
  *(undefined8 **)(param_2 + 0x248) = puVar6;
  return;
}

