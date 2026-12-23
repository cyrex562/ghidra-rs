
void renameFixQuotes(undefined8 param_1,undefined8 param_2,int param_3)

{
  sqlite3NestedParse(param_1,
                     "UPDATE \"%w\".sqlite_master SET sql = sqlite_rename_quotefix(%Q, sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                     ,param_2,param_2);
  if (param_3 == 0) {
    sqlite3NestedParse(param_1,
                       "UPDATE temp.sqlite_master SET sql = sqlite_rename_quotefix(\'temp\', sql)WHERE name NOT LIKE \'sqliteX_%%\' ESCAPE \'X\' AND sql NOT LIKE \'create virtual%%\'"
                      );
    return;
  }
  return;
}

