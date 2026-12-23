
void returnSingleInt(undefined8 *param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 *puVar2;
  undefined4 *puVar3;
  
  puVar2 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,8);
  if (puVar2 != (undefined8 *)0x0) {
    *puVar2 = param_2;
  }
  sqlite3VdbeAddOp4(param_1,0x47,0,1,0,puVar2,0xfffffff2);
  iVar1 = *(int *)(param_1 + 0x13);
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    puVar3 = (undefined4 *)(param_1[0x12] + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    *puVar3 = 0x52;
    *(undefined8 *)(puVar3 + 1) = 0x100000001;
    puVar3[3] = 0;
    *(undefined8 *)(puVar3 + 4) = 0;
    return;
  }
  growOp3(param_1,0x52,1,1,0);
  return;
}

