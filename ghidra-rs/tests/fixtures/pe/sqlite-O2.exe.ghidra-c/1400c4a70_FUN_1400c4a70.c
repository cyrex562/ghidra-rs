
void FUN_1400c4a70(longlong *param_1,undefined8 param_2,int param_3)

{
  undefined8 uVar1;
  
  uVar1 = param_2;
  FUN_140082750(param_1,
                "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_quotefix(%Q, sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                ,param_2,param_2);
  if (param_3 == 0) {
    FUN_140082750(param_1,
                  "UPDATE temp.sqlite_master SET sql = sqlite_rename_quotefix(\'temp\', sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                  ,param_2,uVar1);
  }
  return;
}

