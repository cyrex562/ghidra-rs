
void FUN_14009abc0(longlong param_1,int param_2,undefined4 param_3)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  
  if (0 < param_2) {
    iVar1 = *(int *)(param_1 + 0x98);
    lVar3 = (longlong)iVar1;
    if (iVar1 < *(int *)(param_1 + 0x9c)) {
      *(int *)(param_1 + 0x98) = iVar1 + 1;
      lVar2 = *(longlong *)(param_1 + 0x90);
      *(undefined4 *)(lVar2 + lVar3 * 0x18) = 0x31;
      *(int *)(lVar2 + 4 + lVar3 * 0x18) = param_2;
      *(undefined4 *)(lVar2 + 8 + lVar3 * 0x18) = param_3;
      *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = 1;
      *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(param_1,0x31,param_2,param_3,1);
    }
  }
  return;
}

