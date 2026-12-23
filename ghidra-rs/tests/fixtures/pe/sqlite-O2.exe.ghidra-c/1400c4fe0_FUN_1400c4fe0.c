
void FUN_1400c4fe0(undefined8 *param_1,uint param_2,longlong *param_3)

{
  ushort uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong *plVar4;
  ushort uVar5;
  ulonglong uVar6;
  longlong *plVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  lVar2 = *(longlong *)(param_1[1] + 8);
  plVar7 = (longlong *)*param_3;
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)*(uint *)(plVar7 + 1) & 0x3f) & 1) == 0) {
    if (1 < (int)param_2) {
      lVar3 = *(longlong *)
               (*(longlong *)(param_1[3] + 0x90) + -8 + (longlong)*(int *)(param_1 + 4) * 0x18);
      uVar8 = 0;
      uVar9 = 1;
      do {
        if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)*(uint *)((double *)param_3[uVar9] + 1) & 0x3f) & 1)
            != 0) {
          return;
        }
        uVar6 = FUN_14003fd90((double *)param_3[uVar8],(double *)param_3[uVar9],lVar3);
        if (-1 < (int)((uint)uVar6 ^ -(uint)(lVar2 != 0))) {
          uVar8 = uVar9 & 0xffffffff;
        }
        uVar9 = uVar9 + 1;
      } while (param_2 != uVar9);
      plVar7 = (longlong *)param_3[uVar8];
    }
    plVar4 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar4 + 9) & 0x24) != 0) {
      FUN_140032c20(plVar4);
    }
    lVar2 = plVar7[1];
    *plVar4 = *plVar7;
    plVar4[1] = lVar2;
    plVar4[2] = plVar7[2];
    uVar1 = *(ushort *)(plVar4 + 1);
    uVar5 = uVar1 & 0xfbff;
    *(ushort *)(plVar4 + 1) = uVar5;
    if (((uVar1 & 0x12) != 0) && ((*(byte *)((longlong)plVar7 + 9) & 8) == 0)) {
      *(ushort *)(plVar4 + 1) = uVar5 | 0x1000;
      FUN_14000d550(plVar4);
      return;
    }
  }
  return;
}

