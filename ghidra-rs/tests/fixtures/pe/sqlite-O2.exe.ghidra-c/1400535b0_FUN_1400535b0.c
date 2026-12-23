
int FUN_1400535b0(longlong param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,
                 undefined4 param_5)

{
  int iVar1;
  longlong lVar2;
  undefined8 uVar3;
  longlong lVar4;
  
  do {
    uVar3 = FUN_140053640(param_1);
    if ((int)uVar3 != 0) {
      return 1;
    }
    iVar1 = *(int *)(param_1 + 0x98);
  } while (*(int *)(param_1 + 0x9c) <= iVar1);
  lVar4 = (longlong)iVar1;
  *(int *)(param_1 + 0x98) = iVar1 + 1;
  lVar2 = *(longlong *)(param_1 + 0x90);
  *(undefined1 *)(lVar2 + lVar4 * 0x18) = param_2;
  *(undefined2 *)(lVar2 + 2 + lVar4 * 0x18) = 0;
  *(undefined4 *)(lVar2 + 4 + lVar4 * 0x18) = param_3;
  *(undefined4 *)(lVar2 + 8 + lVar4 * 0x18) = param_4;
  *(undefined4 *)(lVar2 + 0xc + lVar4 * 0x18) = param_5;
  *(undefined8 *)(lVar2 + 0x10 + lVar4 * 0x18) = 0;
  *(undefined1 *)(lVar2 + 1 + lVar4 * 0x18) = 0;
  return iVar1;
}

