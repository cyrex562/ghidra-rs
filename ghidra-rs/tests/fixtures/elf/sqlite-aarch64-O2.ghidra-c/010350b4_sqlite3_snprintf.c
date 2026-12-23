
long sqlite3_snprintf(int param_1,long param_2,undefined8 param_3,undefined8 param_4,
                     undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined1 auStack_b0 [8];
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined1 *local_60;
  undefined1 *puStack_58;
  undefined1 *puStack_50;
  undefined8 uStack_48;
  undefined8 local_40;
  long lStack_38;
  int local_30;
  ulong local_2c;
  undefined2 local_24;
  
  puStack_50 = auStack_b0;
  puStack_58 = auStack_b0 + 0x30;
  if (0 < param_1) {
    local_40 = 0;
    local_2c = 0;
    local_24 = 0;
    uStack_48 = 0xffffff80ffffffd8;
    local_a8 = param_4;
    uStack_a0 = param_5;
    local_98 = param_6;
    uStack_90 = param_7;
    local_88 = param_8;
    local_60 = (undefined1 *)register0x00000008;
    lStack_38 = param_2;
    local_30 = param_1;
    sqlite3_str_vappendf(&local_40,param_3,&local_60);
    *(undefined1 *)(param_2 + (local_2c >> 0x20)) = 0;
  }
  return param_2;
}

