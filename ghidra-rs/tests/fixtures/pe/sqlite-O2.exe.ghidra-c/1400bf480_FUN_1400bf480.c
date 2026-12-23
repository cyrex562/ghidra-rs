
void FUN_1400bf480(longlong param_1,int param_2,undefined4 param_3)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  
  if (0 < param_2) {
    lVar2 = *(longlong *)(param_1 + 0x10);
    iVar1 = *(int *)(lVar2 + 0x98);
    lVar3 = (longlong)iVar1;
    if (iVar1 < *(int *)(lVar2 + 0x9c)) {
      *(int *)(lVar2 + 0x98) = iVar1 + 1;
      lVar2 = *(longlong *)(lVar2 + 0x90);
      *(undefined4 *)(lVar2 + lVar3 * 0x18) = 0x9d;
      *(int *)(lVar2 + 4 + lVar3 * 0x18) = param_2;
      *(undefined4 *)(lVar2 + 8 + lVar3 * 0x18) = param_3;
      *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = 0;
      *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(lVar2,0x9d,param_2,param_3,0);
    }
  }
  return;
}

