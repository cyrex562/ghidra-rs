
void FUN_140053550(longlong param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,
                  undefined4 param_5)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  
  iVar1 = *(int *)(param_1 + 0x98);
  lVar3 = (longlong)iVar1;
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    lVar2 = *(longlong *)(param_1 + 0x90);
    *(undefined1 *)(lVar2 + lVar3 * 0x18) = param_2;
    *(undefined2 *)(lVar2 + 2 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar2 + 4 + lVar3 * 0x18) = param_3;
    *(undefined4 *)(lVar2 + 8 + lVar3 * 0x18) = param_4;
    *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = param_5;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined1 *)(lVar2 + 1 + lVar3 * 0x18) = 0;
    return;
  }
  FUN_1400535b0(param_1,param_2,param_3,param_4,param_5);
  return;
}

