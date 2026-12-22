
ulong sqlite3VdbeAddOp3(long param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
                       undefined4 param_5)

{
  uint uVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  
  uVar1 = *(uint *)(param_1 + 0x98);
  if ((int)uVar1 < *(int *)(param_1 + 0x9c)) {
    *(uint *)(param_1 + 0x98) = uVar1 + 1;
    lVar3 = (long)(int)uVar1;
    lVar2 = *(long *)(param_1 + 0x90);
    *(char *)(lVar2 + lVar3 * 0x18) = (char)param_2;
    *(undefined2 *)(lVar2 + 2 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar2 + 4 + lVar3 * 0x18) = param_3;
    *(undefined4 *)(lVar2 + 8 + lVar3 * 0x18) = param_4;
    *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = param_5;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined1 *)(lVar2 + 1 + lVar3 * 0x18) = 0;
    return (ulong)uVar1;
  }
  uVar4 = growOp3(param_1,param_2,param_3);
  return uVar4;
}

