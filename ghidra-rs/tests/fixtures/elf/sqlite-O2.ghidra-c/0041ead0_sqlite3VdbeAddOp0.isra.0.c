
void sqlite3VdbeAddOp0_isra_0(long param_1,undefined1 param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  
  iVar1 = *(int *)(param_1 + 0x98);
  lVar3 = (long)iVar1;
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    lVar2 = *(long *)(param_1 + 0x90);
    *(undefined1 *)(lVar2 + lVar3 * 0x18) = param_2;
    *(undefined2 *)(lVar2 + 2 + lVar3 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 4 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined1 *)(lVar2 + 1 + lVar3 * 0x18) = 0;
    return;
  }
  growOp3(param_1,param_2,0,0,0);
  return;
}

