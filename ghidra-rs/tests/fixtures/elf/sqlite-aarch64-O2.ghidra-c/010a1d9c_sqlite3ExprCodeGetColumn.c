
undefined4
sqlite3ExprCodeGetColumn
          (long param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5,
          byte param_6)

{
  long *plVar1;
  char *pcVar2;
  
  sqlite3ExprCodeGetColumnOfTable(*(undefined8 *)(param_1 + 0x10),param_2,param_4,param_3);
  if (param_6 != 0) {
    plVar1 = *(long **)(param_1 + 0x10);
    if (*(char *)(*plVar1 + 99) == '\0') {
      pcVar2 = (char *)(plVar1[0x12] + (long)(int)plVar1[0x13] * 0x18 + -0x18);
    }
    else {
      pcVar2 = &sqlite3VdbeGetOp_dummy;
    }
    if (*pcVar2 == '\\') {
      *(ushort *)(pcVar2 + 2) = (ushort)param_6;
    }
  }
  return param_5;
}

