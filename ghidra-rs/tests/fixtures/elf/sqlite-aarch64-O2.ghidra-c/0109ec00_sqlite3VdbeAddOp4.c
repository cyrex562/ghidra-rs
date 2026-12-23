
int sqlite3VdbeAddOp4(long *param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,
                     undefined4 param_5,long param_6,int param_7)

{
  int iVar1;
  int iVar2;
  long lVar3;
  undefined1 *puVar4;
  
  iVar2 = (int)param_1[0x13];
  if (iVar2 < *(int *)((long)param_1 + 0x9c)) {
    puVar4 = (undefined1 *)(param_1[0x12] + (long)iVar2 * 0x18);
    *(int *)(param_1 + 0x13) = iVar2 + 1;
    *puVar4 = param_2;
    *(undefined2 *)(puVar4 + 2) = 0;
    *(undefined4 *)(puVar4 + 4) = param_3;
    *(undefined4 *)(puVar4 + 8) = param_4;
    *(undefined4 *)(puVar4 + 0xc) = param_5;
    *(undefined8 *)(puVar4 + 0x10) = 0;
    puVar4[1] = 0;
  }
  else {
    iVar2 = growOp3(param_1);
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    iVar1 = iVar2;
    if (iVar2 < 0) {
      iVar1 = (int)param_1[0x13] + -1;
    }
    lVar3 = param_1[0x12] + (long)iVar1 * 0x18;
    if ((param_7 < 0) && (*(char *)(lVar3 + 1) == '\0')) {
      if (param_7 == -3) {
        *(int *)(lVar3 + 0x10) = (int)param_6;
        *(undefined1 *)(lVar3 + 1) = 0xfd;
      }
      else if (param_6 != 0) {
        *(long *)(lVar3 + 0x10) = param_6;
        *(char *)(lVar3 + 1) = (char)param_7;
        if (param_7 == -0xc) {
          *(int *)(param_6 + 0x18) = *(int *)(param_6 + 0x18) + 1;
        }
      }
    }
    else {
      vdbeChangeP4Full(param_1,lVar3,param_6,param_7);
    }
  }
  else if (param_7 != -0xc) {
    freeP4(*param_1,param_7,param_6);
  }
  return iVar2;
}

