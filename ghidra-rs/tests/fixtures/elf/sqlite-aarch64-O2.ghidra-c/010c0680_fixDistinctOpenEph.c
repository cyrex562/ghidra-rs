
void fixDistinctOpenEph(long param_1,int param_2,undefined4 param_3,int param_4)

{
  undefined1 *puVar1;
  int iVar2;
  long *plVar3;
  undefined2 *puVar4;
  
  if ((*(int *)(param_1 + 0x30) != 0) || (1 < param_2 - 1U)) {
    return;
  }
  plVar3 = *(long **)(param_1 + 0x10);
  if (*(char *)(*plVar3 + 99) == '\0') {
    puVar4 = (undefined2 *)(plVar3[0x12] + (long)param_4 * 0x18);
    freeP4(*plVar3,(int)*(char *)((long)puVar4 + 1),*(undefined8 *)(puVar4 + 8));
    *(undefined8 *)(puVar4 + 8) = 0;
    *puVar4 = 0xb3;
  }
  iVar2 = (int)((long)param_4 + 1);
  if (param_4 < -1) {
    iVar2 = (int)plVar3[0x13] + -1;
  }
  if ((*(char *)(*plVar3 + 99) == '\0') && (*(char *)(plVar3[0x12] + (long)iVar2 * 0x18) == -0x4c))
  {
    puVar4 = (undefined2 *)(plVar3[0x12] + ((long)param_4 + 1) * 0x18);
    freeP4(*plVar3,(int)*(char *)((long)puVar4 + 1),*(undefined8 *)(puVar4 + 8));
    *(undefined8 *)(puVar4 + 8) = 0;
    *puVar4 = 0xb3;
  }
  if (param_2 == 2) {
    if (param_4 < 0) {
      param_4 = (int)plVar3[0x13] + -1;
    }
    if (*(char *)(*plVar3 + 99) == '\0') {
      puVar1 = (undefined1 *)(plVar3[0x12] + (long)param_4 * 0x18);
    }
    else {
      puVar1 = &sqlite3VdbeGetOp_dummy;
    }
    *puVar1 = 0x49;
    *(undefined4 *)(puVar1 + 4) = 1;
    *(undefined4 *)(puVar1 + 8) = param_3;
  }
  return;
}

