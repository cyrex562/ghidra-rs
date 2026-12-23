
long sqlite3_vsnprintf(int param_1,long param_2,undefined8 param_3,undefined8 *param_4)

{
  undefined8 local_60;
  undefined8 uStack_58;
  undefined8 uStack_50;
  undefined8 uStack_48;
  undefined8 local_40;
  long lStack_38;
  int local_30;
  ulong local_2c;
  undefined2 local_24;
  
  if (0 < param_1) {
    uStack_58 = param_4[1];
    local_60 = *param_4;
    uStack_48 = param_4[3];
    uStack_50 = param_4[2];
    local_40 = 0;
    local_2c = 0;
    local_24 = 0;
    lStack_38 = param_2;
    local_30 = param_1;
    sqlite3_str_vappendf(&local_40,param_3,&local_60);
    *(undefined1 *)(param_2 + (local_2c >> 0x20)) = 0;
  }
  return param_2;
}

