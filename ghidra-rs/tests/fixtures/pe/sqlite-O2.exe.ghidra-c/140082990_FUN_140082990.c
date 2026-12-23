
void FUN_140082990(longlong *param_1,int param_2)

{
  int iVar1;
  longlong lVar2;
  int iVar3;
  longlong lVar4;
  
  lVar2 = param_1[2];
  iVar3 = **(int **)(*(longlong *)(*param_1 + 0x20) + 0x18 + (longlong)param_2 * 0x20) + 1;
  iVar1 = *(int *)(lVar2 + 0x98);
  lVar4 = (longlong)iVar1;
  if (iVar1 < *(int *)(lVar2 + 0x9c)) {
    *(int *)(lVar2 + 0x98) = iVar1 + 1;
    lVar2 = *(longlong *)(lVar2 + 0x90);
    *(undefined4 *)(lVar2 + lVar4 * 0x18) = 0x62;
    *(int *)(lVar2 + 4 + lVar4 * 0x18) = param_2;
    *(undefined4 *)(lVar2 + 8 + lVar4 * 0x18) = 1;
    *(int *)(lVar2 + 0xc + lVar4 * 0x18) = iVar3;
    *(undefined8 *)(lVar2 + 0x10 + lVar4 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(lVar2,0x62,param_2,1,iVar3);
  }
  return;
}

