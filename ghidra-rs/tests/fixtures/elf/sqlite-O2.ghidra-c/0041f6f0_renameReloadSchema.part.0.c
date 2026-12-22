
void renameReloadSchema_part_0(long *param_1,int param_2,undefined2 param_3)

{
  sqlite3VdbeAddOp3(param_1[2],0x62,param_2,1,
                    **(int **)((long)param_2 * 0x20 + *(long *)(*param_1 + 0x20) + 0x18) + 1);
  sqlite3VdbeAddParseSchemaOp(param_1[2],param_2,0,param_3);
  if (param_2 == 1) {
    return;
  }
  sqlite3VdbeAddParseSchemaOp(param_1[2],1,0,param_3);
  return;
}

