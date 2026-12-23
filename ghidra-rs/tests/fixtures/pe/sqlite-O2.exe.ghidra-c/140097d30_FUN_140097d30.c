
void FUN_140097d30(longlong param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar2 = *(longlong *)(param_1 + 0x10);
  iVar1 = *(int *)(lVar2 + 0x98);
  lVar3 = (longlong)iVar1;
  if (iVar1 < *(int *)(lVar2 + 0x9c)) {
    *(int *)(lVar2 + 0x98) = iVar1 + 1;
    lVar2 = *(longlong *)(lVar2 + 0x90);
    *(undefined4 *)(lVar2 + lVar3 * 0x18) = 0x4d;
    *(undefined4 *)(lVar2 + 4 + lVar3 * 0x18) = param_2;
    *(undefined4 *)(lVar2 + 8 + lVar3 * 0x18) = param_3;
    *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = param_4;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(lVar2,0x4d,param_2,param_3,param_4);
  }
  return;
}

