
int sqlite3VdbeAddOp4(long param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
                     undefined4 param_5,undefined8 param_6,undefined4 param_7)

{
  long lVar1;
  int iVar2;
  long lVar3;
  
  iVar2 = *(int *)(param_1 + 0x98);
  if (iVar2 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar2 + 1;
    lVar3 = (long)iVar2;
    lVar1 = *(long *)(param_1 + 0x90);
    *(char *)(lVar1 + lVar3 * 0x18) = (char)param_2;
    *(undefined2 *)(lVar1 + 2 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar1 + 4 + lVar3 * 0x18) = param_3;
    *(undefined4 *)(lVar1 + 8 + lVar3 * 0x18) = param_4;
    *(undefined4 *)(lVar1 + 0xc + lVar3 * 0x18) = param_5;
    *(undefined8 *)(lVar1 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined1 *)(lVar1 + 1 + lVar3 * 0x18) = 0;
  }
  else {
    iVar2 = growOp3(param_1,param_2);
  }
  sqlite3VdbeChangeP4(param_1,iVar2,param_6,param_7);
  return iVar2;
}

