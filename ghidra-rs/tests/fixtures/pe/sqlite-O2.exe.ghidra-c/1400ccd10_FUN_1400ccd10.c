
void FUN_1400ccd10(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  ushort uVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 uVar5;
  longlong *plVar6;
  undefined8 *puVar7;
  
  puVar7 = param_1;
  plVar6 = param_3;
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    param_2 = 0x10;
    lVar4 = FUN_14000e330((longlong)param_1,0x10);
  }
  else {
    lVar4 = *(longlong *)(param_1[2] + 0x10);
  }
  if (lVar4 == 0) {
    return;
  }
  if (*(longlong *)(lVar4 + 8) != 0) {
    return;
  }
  plVar2 = (longlong *)*param_3;
  if (((plVar2 == (longlong *)0x0) ||
      (uVar5 = FUN_1400020d0(puVar7,param_2,plVar6,param_4), (int)uVar5 != 0)) ||
     (plVar6 = (longlong *)FUN_140002c10(0x38), plVar6 == (longlong *)0x0)) {
LAB_1400ccd76:
    *(undefined8 *)(lVar4 + 8) = 0;
    plVar6 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar6 + 9) & 0x24) == 0) {
      *(undefined2 *)(plVar6 + 1) = 1;
    }
    else {
      FUN_140032c20(plVar6);
      plVar6 = (longlong *)*param_1;
    }
    *(undefined4 *)((longlong)param_1 + 0x24) = 7;
    lVar4 = plVar6[5];
    if ((*(char *)(lVar4 + 99) == '\0') && (*(char *)(lVar4 + 100) == '\0')) {
      *(undefined1 *)(lVar4 + 99) = 1;
      if (0 < *(int *)(lVar4 + 0xe4)) {
        *(undefined4 *)(lVar4 + 0x198) = 1;
      }
      *(int *)(lVar4 + 0x1a0) = *(int *)(lVar4 + 0x1a0) + 1;
      *(undefined2 *)(lVar4 + 0x1a4) = 0;
      if (*(longlong *)(lVar4 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar4 + 0x160) + 0x18) = 7;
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
        goto LAB_1400ccd76;
      }
    }
    *(longlong **)(lVar4 + 8) = plVar6;
  }
  return;
}

