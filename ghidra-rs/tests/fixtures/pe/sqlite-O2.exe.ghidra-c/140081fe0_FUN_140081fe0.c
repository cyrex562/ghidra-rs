
void FUN_140081fe0(longlong param_1,undefined4 param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  
  iVar2 = *(int *)(param_1 + 0x98);
  lVar4 = (longlong)iVar2;
  if (iVar2 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar2 + 1;
    lVar3 = *(longlong *)(param_1 + 0x90);
    *(undefined4 *)(lVar3 + lVar4 * 0x18) = 0x43;
    *(undefined4 *)(lVar3 + 4 + lVar4 * 0x18) = param_2;
    puVar1 = (undefined8 *)(lVar3 + 8 + lVar4 * 0x18);
    *puVar1 = 0;
    puVar1[1] = 0;
  }
  else {
    FUN_1400535b0(param_1,0x43,param_2,0,0);
  }
  lVar4 = *(longlong *)(param_1 + 0x18);
  *(undefined1 *)(lVar4 + 0x1f) = 0;
  *(undefined4 *)(lVar4 + 0x28) = 0;
  return;
}

