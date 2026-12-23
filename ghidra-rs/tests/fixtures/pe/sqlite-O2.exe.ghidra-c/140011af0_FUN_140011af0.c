
void FUN_140011af0(longlong *param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,
                  undefined4 param_5,undefined4 param_6)

{
  longlong lVar1;
  int iVar2;
  longlong lVar3;
  
  iVar2 = (int)param_1[0x13];
  if (iVar2 < *(int *)((longlong)param_1 + 0x9c)) {
    lVar3 = (longlong)iVar2;
    *(int *)(param_1 + 0x13) = iVar2 + 1;
    lVar1 = param_1[0x12];
    *(undefined1 *)(lVar1 + lVar3 * 0x18) = param_2;
    *(undefined2 *)(lVar1 + 2 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar1 + 4 + lVar3 * 0x18) = param_3;
    *(undefined4 *)(lVar1 + 8 + lVar3 * 0x18) = param_4;
    *(undefined4 *)(lVar1 + 0xc + lVar3 * 0x18) = param_5;
    *(undefined8 *)(lVar1 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined1 *)(lVar1 + 1 + lVar3 * 0x18) = 0;
  }
  else {
    iVar2 = FUN_1400535b0((longlong)param_1,param_2,param_3,param_4,param_5);
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    lVar1 = param_1[0x12];
    *(undefined1 *)(lVar1 + 1 + (longlong)iVar2 * 0x18) = 0xfd;
    *(undefined4 *)(lVar1 + 0x10 + (longlong)iVar2 * 0x18) = param_6;
  }
  return;
}

