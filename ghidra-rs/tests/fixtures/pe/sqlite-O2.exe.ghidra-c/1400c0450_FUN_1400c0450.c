
int FUN_1400c0450(longlong param_1)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  
  iVar3 = *(int *)(param_1 + 0x98);
  if (iVar3 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar3 + 1;
    lVar5 = *(longlong *)(param_1 + 0x90);
    puVar1 = (undefined8 *)(lVar5 + (longlong)iVar3 * 0x18);
    *puVar1 = 0x300000052;
    puVar1[1] = 1;
    *(undefined8 *)(lVar5 + 0x10 + (longlong)iVar3 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(param_1,0x52,3,1,0);
  }
  iVar3 = *(int *)(param_1 + 0x98);
  if (iVar3 < *(int *)(param_1 + 0x9c)) {
    lVar4 = (longlong)iVar3;
    *(int *)(param_1 + 0x98) = iVar3 + 1;
    lVar5 = *(longlong *)(param_1 + 0x90);
    *(undefined8 *)(lVar5 + lVar4 * 0x18) = 0x100000031;
    *(int *)(lVar5 + 8 + lVar4 * 0x18) = iVar3 + 2;
    *(undefined4 *)(lVar5 + 0xc + lVar4 * 0x18) = 1;
    *(undefined8 *)(lVar5 + 0x10 + lVar4 * 0x18) = 0;
  }
  else {
    iVar3 = FUN_1400535b0(param_1,0x31,1,iVar3 + 2,1);
  }
  iVar2 = *(int *)(param_1 + 0x98);
  lVar5 = (longlong)iVar2;
  if (iVar2 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar2 + 1;
    lVar4 = *(longlong *)(param_1 + 0x90);
    *(undefined1 *)(lVar4 + lVar5 * 0x18) = 0x45;
    puVar1 = (undefined8 *)(lVar4 + 1 + lVar5 * 0x18);
    *puVar1 = 0;
    puVar1[1] = 0;
    *(undefined8 *)(lVar4 + 0x10 + lVar5 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(param_1,0x45,0,0,0);
  }
  return iVar3;
}

