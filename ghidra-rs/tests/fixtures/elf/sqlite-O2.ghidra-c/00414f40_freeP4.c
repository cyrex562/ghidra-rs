
void freeP4(long param_1,undefined4 param_2,int *param_3)

{
  switch(param_2) {
  case 0xffffffef:
  case 0xfffffff1:
  case 0xfffffff2:
  case 0xfffffff3:
  case 0xfffffff9:
    if (param_3 == (int *)0x0) {
      return;
    }
    goto LAB_00414f75;
  case 0xfffffff0:
    freeP4FuncCtx(param_1,param_3);
    return;
  case 0xfffffff4:
    if (*(long *)(param_1 + 0x2f8) == 0) {
      sqlite3VtabUnlock();
      return;
    }
    break;
  case 0xfffffff5:
    if (*(long *)(param_1 + 0x2f8) != 0) {
      freeP4Mem(param_1,param_3);
      return;
    }
    if (param_3 != (int *)0x0) {
      sqlite3ValueFree_part_0();
      return;
    }
    break;
  case 0xfffffff7:
    if (((*(long *)(param_1 + 0x2f8) == 0) && (param_3 != (int *)0x0)) &&
       (*param_3 = *param_3 + -1, *param_3 == 0)) {
      sqlite3DbFreeNN(*(undefined8 *)(param_3 + 4),param_3);
      return;
    }
    break;
  case 0xfffffff8:
    if ((*(byte *)(param_3 + 1) & 0x10) == 0) {
      return;
    }
LAB_00414f75:
    sqlite3DbFreeNN(param_1,param_3);
    return;
  }
  return;
}

