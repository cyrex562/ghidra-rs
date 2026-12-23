
undefined8 * sqlite3WindowOffsetExpr(undefined8 *param_1,undefined8 *param_2)

{
  byte bVar1;
  undefined8 *local_60;
  code *local_58;
  code *local_50;
  undefined8 uStack_48;
  undefined8 local_40;
  ulong local_38;
  
  local_40._0_6_ = CONCAT24(1,(undefined4)local_40);
  local_38 = local_38 & 0xffffffff00000000;
  local_58 = exprNodeIsConstant;
  local_50 = sqlite3SelectWalkFail;
  if (param_2 != (undefined8 *)0x0) {
    walkExpr(&local_60,param_2);
    if (local_40._4_2_ == 0) {
      bVar1 = *(byte *)((long)param_1 + 0x10c);
      if (1 < bVar1) {
        local_58 = renameUnmapExprCb;
        local_50 = renameUnmapSelectCb;
        uStack_48 = 0;
        local_40 = 0;
        local_38 = 0;
        *(undefined1 *)((long)param_1 + 0x10c) = 3;
        local_60 = param_1;
        walkExpr(&local_60,param_2);
        *(byte *)((long)param_1 + 0x10c) = bVar1;
      }
      sqlite3ExprDeleteNN(*param_1,param_2);
      param_2 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
      if (param_2 != (undefined8 *)0x0) {
        param_2[8] = 0;
        param_2[1] = 0;
        *param_2 = 0;
        param_2[3] = 0;
        param_2[2] = 0;
        *(undefined1 *)param_2 = 0x78;
        param_2[5] = 0;
        param_2[4] = 0;
        param_2[7] = 0;
        param_2[6] = 0;
        *(undefined2 *)((long)param_2 + 0x32) = 0xffff;
        *(undefined4 *)(param_2 + 5) = 1;
      }
    }
  }
  return param_2;
}

