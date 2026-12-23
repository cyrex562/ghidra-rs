
void FUN_140080c30(longlong *param_1)

{
  int iVar1;
  longlong lVar2;
  longlong *plVar3;
  longlong lVar4;
  int iVar5;
  
  iVar5 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar5;
  plVar3 = (longlong *)param_1[2];
  if (plVar3 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar3 = FUN_1400119b0(param_1);
    if (plVar3 == (longlong *)0x0) {
      return;
    }
  }
  iVar1 = (int)plVar3[0x13];
  lVar4 = (longlong)iVar1;
  if (iVar1 < *(int *)((longlong)plVar3 + 0x9c)) {
    *(int *)(plVar3 + 0x13) = iVar1 + 1;
    lVar2 = plVar3[0x12];
    *(undefined8 *)(lVar2 + lVar4 * 0x18) = 7;
    *(int *)(lVar2 + 8 + lVar4 * 0x18) = iVar5;
    *(undefined4 *)(lVar2 + 0xc + lVar4 * 0x18) = 0xffffffff;
    *(undefined8 *)(lVar2 + 0x10 + lVar4 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar3,7,0,iVar5,0xffffffff);
  }
  *(byte *)((longlong)plVar3 + 0xd4) = *(byte *)((longlong)plVar3 + 0xd4) | 1;
  if (*(char *)(*(longlong *)(*(longlong *)(*plVar3 + 0x20) + 8) + 0x11) != '\0') {
    *(byte *)(plVar3 + 0x1b) = *(byte *)(plVar3 + 0x1b) | 1;
  }
  return;
}

