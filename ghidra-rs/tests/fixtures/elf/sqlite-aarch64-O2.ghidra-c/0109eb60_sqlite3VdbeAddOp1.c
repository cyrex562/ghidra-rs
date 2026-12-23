
void sqlite3VdbeAddOp1(long param_1,undefined4 param_2,undefined4 param_3)

{
  int iVar1;
  undefined1 *puVar2;
  
  iVar1 = *(int *)(param_1 + 0x98);
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    puVar2 = (undefined1 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    *puVar2 = (char)param_2;
    *(undefined2 *)(puVar2 + 2) = 0;
    *(undefined4 *)(puVar2 + 4) = param_3;
    puVar2[1] = 0;
    *(undefined8 *)(puVar2 + 8) = 0;
    *(undefined8 *)(puVar2 + 0x10) = 0;
    return;
  }
  growOp3(param_1,param_2,param_3,0,0);
  return;
}

