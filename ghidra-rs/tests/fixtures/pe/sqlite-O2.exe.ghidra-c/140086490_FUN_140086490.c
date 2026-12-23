
void FUN_140086490(longlong *param_1,longlong param_2,undefined8 param_3)

{
  longlong *local_58;
  code *local_50;
  code *local_48;
  code *local_40;
  undefined2 local_34;
  undefined8 local_30;
  
  if ((*(char *)(*param_1 + 99) == '\0') && ((*(byte *)(param_2 + 4) & 0x80) == 0)) {
    local_50 = FUN_140086ec0;
    local_58 = param_1;
    if (*(char *)((longlong)param_1 + 0x22) != '\0') {
      local_48 = FUN_140086ed0;
      local_40 = (code *)0x0;
      FUN_14007c190((longlong *)&local_58,param_2);
    }
    local_48 = FUN_140087090;
    local_40 = FUN_14007c630;
    local_34 = 0;
    FUN_14007c190((longlong *)&local_58,param_2);
    if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      local_50 = FUN_140082ec0;
      local_48 = FUN_1400853e0;
      local_40 = (code *)0x0;
      local_58 = param_1;
      local_30 = param_3;
      FUN_14007c190((longlong *)&local_58,param_2);
      if (((int)param_1[6] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
        local_48 = FUN_140089e40;
        local_40 = FUN_140089e50;
        local_50 = FUN_140086ec0;
        local_58 = param_1;
        FUN_14007c190((longlong *)&local_58,param_2);
      }
    }
  }
  return;
}

