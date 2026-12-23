
void FUN_1400b4850(longlong *param_1,longlong *param_2,undefined *param_3,undefined4 param_4,
                  int param_5,undefined4 param_6)

{
  longlong *plVar1;
  longlong *plVar2;
  undefined1 (*pauVar3) [16];
  int iVar4;
  ushort uVar5;
  
  plVar1 = (longlong *)param_1[2];
  if (plVar1 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar1 = FUN_1400119b0(param_1);
  }
  plVar2 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar2 = param_1;
  }
  for (pauVar3 = (undefined1 (*) [16])plVar2[0x2e]; pauVar3 != (undefined1 (*) [16])0x0;
      pauVar3 = *(undefined1 (**) [16])(*pauVar3 + 8)) {
    if ((*(longlong **)*pauVar3 == param_2) && (*(int *)(pauVar3[1] + 8) == param_5))
    goto LAB_1400b48e6;
  }
  pauVar3 = FUN_1400b3730(param_1,param_2,param_3,(ulonglong *)(ulonglong)(uint)param_5);
  if (pauVar3 != (undefined1 (*) [16])0x0) {
LAB_1400b48e6:
    if (*param_2 == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = (ushort)((*(byte *)(*param_1 + 0x31) & 0x20) == 0);
    }
    iVar4 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar4;
    FUN_140073cc0(plVar1,0x2f,param_4,param_6,iVar4,*(longlong **)pauVar3[1],0xfffffffc);
    if (0 < (longlong)(int)plVar1[0x13]) {
      *(ushort *)(plVar1[0x12] + -0x16 + (longlong)(int)plVar1[0x13] * 0x18) = uVar5;
    }
  }
  return;
}

