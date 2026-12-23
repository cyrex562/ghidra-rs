
void FUN_14000df20(undefined8 *param_1,longlong *param_2)

{
  ushort uVar1;
  longlong *plVar2;
  longlong lVar3;
  ushort uVar4;
  
  plVar2 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar2 + 9) & 0x24) != 0) {
    FUN_140032c20(plVar2);
  }
  lVar3 = param_2[1];
  *plVar2 = *param_2;
  plVar2[1] = lVar3;
  plVar2[2] = param_2[2];
  uVar1 = *(ushort *)(plVar2 + 1);
  uVar4 = uVar1 & 0xfbff;
  *(ushort *)(plVar2 + 1) = uVar4;
  if (((uVar1 & 0x12) == 0) || ((*(byte *)((longlong)param_2 + 9) & 8) != 0)) {
    return;
  }
  *(ushort *)(plVar2 + 1) = uVar4 | 0x1000;
  FUN_14000d550(plVar2);
  return;
}

