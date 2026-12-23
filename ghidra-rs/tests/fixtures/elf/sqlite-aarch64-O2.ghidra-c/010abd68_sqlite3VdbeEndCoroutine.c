
void sqlite3VdbeEndCoroutine(long param_1,undefined4 param_2)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  
  iVar1 = *(int *)(param_1 + 0x98);
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    puVar3 = (undefined4 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    *puVar3 = 0x43;
    puVar3[1] = param_2;
    *(undefined8 *)(puVar3 + 2) = 0;
    *(undefined8 *)(puVar3 + 4) = 0;
  }
  else {
    growOp3(param_1,0x43,param_2,0,0);
  }
  lVar2 = *(long *)(param_1 + 0x18);
  *(undefined1 *)(lVar2 + 0x1f) = 0;
  *(undefined4 *)(lVar2 + 0x28) = 0;
  return;
}

