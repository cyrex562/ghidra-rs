
void FUN_1400cc870(undefined8 *param_1)

{
  ushort uVar1;
  longlong *plVar2;
  longlong *plVar3;
  longlong lVar4;
  ushort uVar5;
  longlong *plVar6;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar6 = (longlong *)FUN_14000e330((longlong)param_1,0x10);
  }
  else {
    plVar6 = *(longlong **)(param_1[2] + 0x10);
  }
  if ((plVar6 != (longlong *)0x0) && (plVar2 = (longlong *)*plVar6, plVar2 != (longlong *)0x0)) {
    plVar3 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar3 + 9) & 0x24) != 0) {
      FUN_140032c20(plVar3);
    }
    lVar4 = plVar2[1];
    *plVar3 = *plVar2;
    plVar3[1] = lVar4;
    plVar3[2] = plVar2[2];
    uVar1 = *(ushort *)(plVar3 + 1);
    uVar5 = uVar1 & 0xfbff;
    *(ushort *)(plVar3 + 1) = uVar5;
    if (((uVar1 & 0x12) != 0) && ((*(byte *)((longlong)plVar2 + 9) & 8) == 0)) {
      *(ushort *)(plVar3 + 1) = uVar5 | 0x1000;
      FUN_14000d550(plVar3);
    }
    FUN_14000d600((longlong *)*plVar6);
    *plVar6 = 0;
  }
  return;
}

