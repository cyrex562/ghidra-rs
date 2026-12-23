
void FUN_1400c6a00(undefined8 *param_1,undefined8 param_2,longlong *param_3)

{
  ushort uVar1;
  longlong *plVar2;
  longlong *plVar3;
  longlong lVar4;
  ushort uVar5;
  ulonglong uVar6;
  
  uVar6 = FUN_14003fd90((double *)*param_3,(double *)param_3[1],
                        *(longlong *)
                         (*(longlong *)(param_1[3] + 0x90) + -8 +
                         (longlong)*(int *)(param_1 + 4) * 0x18));
  if ((int)uVar6 != 0) {
    plVar2 = (longlong *)*param_3;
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
      return;
    }
  }
  return;
}

