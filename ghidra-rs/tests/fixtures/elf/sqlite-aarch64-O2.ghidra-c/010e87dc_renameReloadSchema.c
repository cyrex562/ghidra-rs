
void renameReloadSchema(long *param_1,int param_2,undefined4 param_3)

{
  int iVar1;
  int iVar2;
  long lVar3;
  undefined4 *puVar4;
  
  lVar3 = param_1[2];
  if (lVar3 != 0) {
    iVar1 = *(int *)(lVar3 + 0x98);
    iVar2 = **(int **)(*(long *)(*param_1 + 0x20) + (long)param_2 * 0x20 + 0x18);
    if (iVar1 < *(int *)(lVar3 + 0x9c)) {
      puVar4 = (undefined4 *)(*(long *)(lVar3 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar3 + 0x98) = iVar1 + 1;
      *puVar4 = 0x62;
      puVar4[1] = param_2;
      puVar4[2] = 1;
      puVar4[3] = iVar2 + 1;
      *(undefined8 *)(puVar4 + 4) = 0;
    }
    else {
      growOp3(lVar3,0x62,param_2,1);
    }
    sqlite3VdbeAddParseSchemaOp(param_1[2],param_2,0,param_3);
    if (param_2 != 1) {
      sqlite3VdbeAddParseSchemaOp(param_1[2],1,0,param_3);
      return;
    }
  }
  return;
}

