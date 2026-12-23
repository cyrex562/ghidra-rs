
void renumberCursors(undefined8 param_1,long param_2,undefined4 param_3,undefined8 param_4)

{
  undefined8 local_50;
  code *pcStack_48;
  code *pcStack_40;
  undefined8 uStack_38;
  undefined8 local_30;
  undefined8 uStack_28;
  
  srclistRenumberCursors(param_1,param_4,*(undefined8 *)(param_2 + 0x28),param_3);
  local_30 = 0;
  local_50 = 0;
  uStack_38 = 0;
  pcStack_48 = renumberCursorsCb;
  pcStack_40 = sqlite3SelectWalkNoop;
  uStack_28 = param_4;
  sqlite3WalkSelect(&local_50,param_2);
  return;
}

