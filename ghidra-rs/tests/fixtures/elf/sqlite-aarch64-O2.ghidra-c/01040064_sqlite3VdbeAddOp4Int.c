
void sqlite3VdbeAddOp4Int
               (long *param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,
               undefined4 param_5,undefined4 param_6)

{
  int iVar1;
  undefined1 *puVar2;
  long lVar3;
  
  iVar1 = (int)param_1[0x13];
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    puVar2 = (undefined1 *)(param_1[0x12] + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    *puVar2 = param_2;
    *(undefined2 *)(puVar2 + 2) = 0;
    *(undefined4 *)(puVar2 + 4) = param_3;
    *(undefined4 *)(puVar2 + 8) = param_4;
    *(undefined4 *)(puVar2 + 0xc) = param_5;
    *(undefined8 *)(puVar2 + 0x10) = 0;
    puVar2[1] = 0;
  }
  else {
    iVar1 = growOp3(param_1);
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    lVar3 = param_1[0x12] + (long)iVar1 * 0x18;
    *(undefined1 *)(lVar3 + 1) = 0xfd;
    *(undefined4 *)(lVar3 + 0x10) = param_6;
  }
  return;
}

