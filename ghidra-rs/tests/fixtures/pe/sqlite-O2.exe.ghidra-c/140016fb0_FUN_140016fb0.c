
undefined8 FUN_140016fb0(longlong param_1)

{
  uint uVar1;
  undefined8 *puVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  longlong lVar7;
  longlong *plVar8;
  
  uVar1 = *(uint *)(param_1 + 0x28);
  uVar4 = (ulonglong)(int)uVar1;
  if ((longlong)uVar4 < 1) {
    return 0;
  }
  lVar6 = *(longlong *)(param_1 + 0x20);
  if (uVar1 == 1) {
    uVar5 = 0;
  }
  else {
    plVar8 = (longlong *)(lVar6 + 0x28);
    uVar5 = 0;
    do {
      puVar2 = (undefined8 *)plVar8[-4];
      if (puVar2 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      }
      puVar2 = (undefined8 *)*plVar8;
      if (puVar2 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      }
      uVar5 = uVar5 + 2;
      plVar8 = plVar8 + 8;
    } while ((uVar1 & 0x7ffffffe) != uVar5);
    if ((uVar4 & 1) == 0) goto LAB_140017043;
  }
  puVar2 = *(undefined8 **)(lVar6 + 8 + uVar5 * 0x20);
  if (puVar2 != (undefined8 *)0x0) {
    *(undefined8 *)(puVar2[1] + 8) = *puVar2;
  }
LAB_140017043:
  lVar7 = 8;
  lVar6 = 0;
  do {
    lVar3 = *(longlong *)(*(longlong *)(param_1 + 0x20) + lVar7);
    if (lVar3 != 0) {
      (*DAT_14011cb30)(*(undefined8 *)(*(longlong *)(**(longlong **)(lVar3 + 8) + 0x118) + 0x40));
      uVar4 = (ulonglong)*(uint *)(param_1 + 0x28);
    }
    lVar6 = lVar6 + 1;
    lVar7 = lVar7 + 0x20;
  } while (lVar6 < (int)uVar4);
  return 0;
}

