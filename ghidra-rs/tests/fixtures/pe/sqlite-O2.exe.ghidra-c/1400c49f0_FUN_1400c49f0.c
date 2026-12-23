
void FUN_1400c49f0(longlong *param_1,undefined8 param_2,int param_3,undefined8 param_4)

{
  *(undefined1 *)((longlong)param_1 + 0x1c) = 1;
  FUN_140082750(param_1,
                "SELECT 1 FROM \"%w\".sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, %d, %Q, %d)=NULL "
                ,param_2,param_2);
  if (param_3 == 0) {
    FUN_140082750(param_1,
                  "SELECT 1 FROM temp.sqlite_master WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\' AND sqlite_rename_test(%Q, sql, type, name, 1, %Q, %d)=NULL "
                  ,param_2,param_4);
  }
  return;
}

