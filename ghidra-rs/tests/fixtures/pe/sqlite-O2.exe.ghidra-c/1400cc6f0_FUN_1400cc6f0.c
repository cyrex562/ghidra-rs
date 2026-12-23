
void FUN_1400cc6f0(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  ushort uVar1;
  longlong *plVar2;
  longlong lVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  longlong *plVar6;
  longlong *plVar7;
  
  plVar6 = param_3;
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    param_2 = 0x10;
    puVar4 = (undefined8 *)FUN_14000e330((longlong)param_1,0x10);
  }
  else {
    puVar4 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
  plVar7 = (longlong *)*puVar4;
  FUN_14000d600(plVar7);
  plVar2 = (longlong *)*param_3;
  if (((plVar2 == (longlong *)0x0) ||
      (uVar5 = FUN_1400020d0(plVar7,param_2,plVar6,param_4), (int)uVar5 != 0)) ||
     (plVar6 = (longlong *)FUN_140002c10(0x38), plVar6 == (longlong *)0x0)) {
LAB_1400cc753:
    *puVar4 = 0;
    plVar6 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar6 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar6 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar6);
      plVar6 = (longlong *)*param_1;
    }
    *(undefined4 *)((longlong)param_1 + 0x24) = 7;
    lVar3 = plVar6[5];
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xe4)) {
        *(undefined4 *)(lVar3 + 0x198) = 1;
      }
      *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
      *(undefined2 *)(lVar3 + 0x1a4) = 0;
      if (*(longlong *)(lVar3 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    plVar6[4] = 0;
    plVar6[5] = 0;
    plVar6[2] = 0;
    plVar6[3] = 0;
    *plVar6 = 0;
    plVar6[1] = 0;
    plVar6[6] = 0;
    lVar3 = plVar2[1];
    *plVar6 = *plVar2;
    plVar6[1] = lVar3;
    plVar6[2] = plVar2[2];
    uVar1 = *(ushort *)(plVar6 + 1);
    *(ushort *)(plVar6 + 1) = uVar1 & 0xfbff;
    plVar6[5] = 0;
    if ((uVar1 & 0x12) != 0) {
      *(ushort *)(plVar6 + 1) = uVar1 & 0xe3ff | 0x1000;
      uVar5 = FUN_14000d550(plVar6);
      if ((int)uVar5 != 0) {
        FUN_14000d600(plVar6);
        goto LAB_1400cc753;
      }
    }
    *puVar4 = plVar6;
    *(int *)(puVar4 + 1) = *(int *)(puVar4 + 1) + 1;
  }
  return;
}

