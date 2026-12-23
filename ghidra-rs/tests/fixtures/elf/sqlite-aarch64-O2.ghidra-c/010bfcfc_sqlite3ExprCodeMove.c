
void sqlite3ExprCodeMove(long param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  
  lVar2 = *(long *)(param_1 + 0x10);
  iVar1 = *(int *)(lVar2 + 0x98);
  if (iVar1 < *(int *)(lVar2 + 0x9c)) {
    puVar3 = (undefined4 *)(*(long *)(lVar2 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(lVar2 + 0x98) = iVar1 + 1;
    *puVar3 = 0x4d;
    puVar3[1] = param_2;
    puVar3[2] = param_3;
    puVar3[3] = param_4;
    *(undefined8 *)(puVar3 + 4) = 0;
    return;
  }
  growOp3(lVar2,0x4d);
  return;
}

