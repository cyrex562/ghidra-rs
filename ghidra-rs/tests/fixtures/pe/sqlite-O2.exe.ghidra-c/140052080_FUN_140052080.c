
int FUN_140052080(longlong *param_1,int param_2)

{
  longlong *plVar1;
  longlong lVar2;
  ulonglong uVar3;
  int iVar4;
  ulonglong uVar5;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  lVar2 = *(longlong *)(*plVar1 + 0x118);
  if (param_2 != 0) {
    if (param_2 < 0) {
      uVar3 = (longlong)param_2 * -0x400;
      uVar5 = (longlong)*(int *)(lVar2 + 0x28) + (longlong)*(int *)(lVar2 + 0x24);
      if ((uVar3 | uVar5) >> 0x20 == 0) {
        param_2 = (int)((uVar3 & 0xffffffff) / (uVar5 & 0xffffffff));
      }
      else {
        param_2 = (int)((longlong)uVar3 / (longlong)uVar5);
      }
    }
    *(int *)(lVar2 + 0x20) = param_2;
  }
  uVar3 = (ulonglong)*(int *)(lVar2 + 0x1c);
  if ((longlong)uVar3 < 0) {
    uVar3 = uVar3 * -0x400;
    uVar5 = (longlong)*(int *)(lVar2 + 0x28) + (longlong)*(int *)(lVar2 + 0x24);
    if ((uVar3 | uVar5) >> 0x20 == 0) {
      uVar5 = (uVar3 & 0xffffffff) / (uVar5 & 0xffffffff);
    }
    else {
      uVar5 = (longlong)uVar3 / (longlong)uVar5;
    }
    uVar3 = 1000000000;
    if ((longlong)uVar5 < 1000000000) {
      uVar3 = uVar5;
    }
  }
  iVar4 = *(int *)(lVar2 + 0x20);
  if (*(int *)(lVar2 + 0x20) < (int)uVar3) {
    iVar4 = (int)uVar3;
  }
  return iVar4;
}

