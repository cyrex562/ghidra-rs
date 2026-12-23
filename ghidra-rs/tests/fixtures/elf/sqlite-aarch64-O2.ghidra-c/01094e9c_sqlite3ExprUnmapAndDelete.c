
void sqlite3ExprUnmapAndDelete(undefined8 *param_1,long param_2)

{
  byte bVar1;
  undefined8 *local_60;
  code *pcStack_58;
  code *local_50;
  undefined8 uStack_48;
  undefined8 local_40;
  undefined8 uStack_38;
  
  if (param_2 != 0) {
    bVar1 = *(byte *)((long)param_1 + 0x10c);
    if (1 < bVar1) {
      pcStack_58 = renameUnmapExprCb;
      local_50 = renameUnmapSelectCb;
      uStack_48 = 0;
      *(undefined1 *)((long)param_1 + 0x10c) = 3;
      local_40 = 0;
      uStack_38 = 0;
      local_60 = param_1;
      walkExpr(&local_60);
      *(byte *)((long)param_1 + 0x10c) = bVar1;
    }
    sqlite3ExprDeleteNN(*param_1,param_2);
  }
  return;
}

