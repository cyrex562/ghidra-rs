
void sqlite3DeleteTriggerStep(undefined8 param_1,long param_2)

{
  long lVar1;
  
  if (param_2 == 0) {
    return;
  }
  do {
    lVar1 = *(long *)(param_2 + 0x50);
    if (*(long *)(param_2 + 0x28) != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x30) != 0) {
      exprListDeleteNN(param_1);
    }
    if (*(long *)(param_2 + 0x10) != 0) {
      clearSelect(param_1,*(long *)(param_2 + 0x10),1);
    }
    if (*(long *)(param_2 + 0x38) != 0) {
      sqlite3IdListDelete_part_0(param_1);
    }
    if (*(long *)(param_2 + 0x40) != 0) {
      upsertDelete(param_1);
    }
    sqlite3SrcListDelete(param_1,*(undefined8 *)(param_2 + 0x20));
    if (*(long *)(param_2 + 0x48) != 0) {
      sqlite3DbFreeNN(param_1);
    }
    sqlite3DbFreeNN(param_1,param_2);
    param_2 = lVar1;
  } while (lVar1 != 0);
  return;
}

