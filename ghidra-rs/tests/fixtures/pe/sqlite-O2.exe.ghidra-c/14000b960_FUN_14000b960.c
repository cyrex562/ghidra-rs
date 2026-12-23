
void FUN_14000b960(longlong param_1)

{
  uint uVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong *plVar4;
  ulonglong uVar5;
  longlong *plVar6;
  ulonglong uVar7;
  longlong lVar8;
  longlong lVar9;
  
  uVar1 = *(uint *)(param_1 + 0x28);
  uVar5 = (ulonglong)(int)uVar1;
  if ((longlong)uVar5 < 1) goto LAB_14000ba31;
  lVar8 = *(longlong *)(param_1 + 0x20);
  if (uVar1 == 1) {
    uVar7 = 0;
LAB_14000b9da:
    puVar2 = *(undefined8 **)(lVar8 + 8 + uVar7 * 0x20);
    if (puVar2 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar2[1] + 8) = *puVar2;
    }
  }
  else {
    plVar6 = (longlong *)(lVar8 + 0x28);
    uVar7 = 0;
    do {
      puVar2 = (undefined8 *)plVar6[-4];
      if (puVar2 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      }
      puVar2 = (undefined8 *)*plVar6;
      if (puVar2 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      }
      uVar7 = uVar7 + 2;
      plVar6 = plVar6 + 8;
    } while ((uVar1 & 0x7ffffffe) != uVar7);
    if ((uVar5 & 1) != 0) goto LAB_14000b9da;
  }
  lVar9 = 0x18;
  lVar8 = 0;
  do {
    lVar3 = *(longlong *)(*(longlong *)(param_1 + 0x20) + lVar9);
    if (lVar3 != 0) {
      if (*(int *)(param_1 + 0x48) == 0) {
        FUN_1400437e0(lVar3);
        uVar5 = (ulonglong)*(uint *)(param_1 + 0x28);
      }
      else {
        *(byte *)(lVar3 + 0x72) = *(byte *)(lVar3 + 0x72) | 8;
      }
    }
    lVar8 = lVar8 + 1;
    lVar9 = lVar9 + 0x20;
  } while (lVar8 < (int)uVar5);
LAB_14000ba31:
  *(byte *)(param_1 + 0x2c) = *(byte *)(param_1 + 0x2c) & 0xee;
  plVar6 = *(longlong **)(param_1 + 0x248);
  if (plVar6 != (longlong *)0x0) {
    *(undefined8 *)(param_1 + 0x248) = 0;
    for (lVar8 = *(longlong *)(param_1 + 8); lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 0x10)) {
      *(uint *)(lVar8 + 0xd0) = *(uint *)(lVar8 + 0xd0) & 0xfffffffc | 1;
    }
    do {
      plVar4 = (longlong *)plVar6[5];
      FUN_140030100(plVar6);
      plVar6 = plVar4;
    } while (plVar4 != (longlong *)0x0);
  }
  if (*(int *)(param_1 + 0x48) == 0) {
    FUN_140054c20(param_1);
    return;
  }
  return;
}

