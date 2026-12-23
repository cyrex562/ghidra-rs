
void sqlite3VdbeExplainPop(long param_1)

{
  int iVar1;
  undefined4 uVar2;
  undefined1 *puVar3;
  long *plVar4;
  
  iVar1 = *(int *)(param_1 + 0x118);
  uVar2 = 0;
  if (iVar1 != 0) {
    plVar4 = *(long **)(param_1 + 0x10);
    if (iVar1 < 0) {
      iVar1 = (int)plVar4[0x13] + -1;
    }
    if (*(char *)(*plVar4 + 99) == '\0') {
      puVar3 = (undefined1 *)(plVar4[0x12] + (long)iVar1 * 0x18);
    }
    else {
      puVar3 = &sqlite3VdbeGetOp_dummy;
    }
    uVar2 = *(undefined4 *)(puVar3 + 8);
  }
  *(undefined4 *)(param_1 + 0x118) = uVar2;
  return;
}

