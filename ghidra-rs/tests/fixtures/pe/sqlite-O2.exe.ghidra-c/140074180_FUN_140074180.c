
void FUN_140074180(longlong param_1,undefined4 param_2)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  
  iVar1 = *(int *)(param_1 + 0x98);
  lVar3 = (longlong)iVar1;
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    lVar2 = *(longlong *)(param_1 + 0x90);
    *(undefined8 *)(lVar2 + lVar3 * 0x18) = 0xb;
    *(undefined4 *)(lVar2 + 8 + lVar3 * 0x18) = param_2;
    *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(param_1,0xb,0,param_2,0);
  }
  return;
}

