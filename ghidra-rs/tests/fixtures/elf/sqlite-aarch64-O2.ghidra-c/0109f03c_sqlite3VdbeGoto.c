
void sqlite3VdbeGoto(long param_1,undefined4 param_2)

{
  int iVar1;
  undefined8 *puVar2;
  
  iVar1 = *(int *)(param_1 + 0x98);
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    puVar2 = (undefined8 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    *puVar2 = 0xb;
    *(undefined4 *)(puVar2 + 1) = param_2;
    *(undefined4 *)((long)puVar2 + 0xc) = 0;
    puVar2[2] = 0;
    return;
  }
  growOp3(param_1,0xb,0,param_2,0);
  return;
}

