
undefined8 memIntValue(long param_1)

{
  undefined8 local_18;
  
  local_18 = 0;
  sqlite3Atoi64(*(undefined8 *)(param_1 + 0x10),&local_18,*(undefined4 *)(param_1 + 0xc),
                *(undefined1 *)(param_1 + 10));
  return local_18;
}

