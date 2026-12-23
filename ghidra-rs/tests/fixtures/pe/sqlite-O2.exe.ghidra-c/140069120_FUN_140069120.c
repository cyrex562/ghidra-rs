
void FUN_140069120(longlong *param_1,char *param_2)

{
  byte bVar1;
  longlong *local_50;
  code *local_48;
  code *local_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 local_28;
  
  if (param_2 != (char *)0x0) {
    bVar1 = *(byte *)((longlong)param_1 + 0x10c);
    if (1 < bVar1) {
      local_38 = 0;
      uStack_30 = 0;
      local_28 = 0;
      local_48 = FUN_14008a290;
      local_40 = FUN_14008a300;
      *(undefined1 *)((longlong)param_1 + 0x10c) = 3;
      local_50 = param_1;
      FUN_14007c080((longlong)&local_50,(longlong)param_2);
      *(byte *)((longlong)param_1 + 0x10c) = bVar1;
    }
    FUN_14004fd70(*param_1,param_2);
  }
  return;
}

