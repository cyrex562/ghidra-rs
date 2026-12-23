
void FUN_004207f0(undefined4 *param_1,undefined4 param_2,uint param_3,undefined4 param_4,
                 undefined2 param_5,undefined4 param_6,uint param_7,undefined4 param_8,
                 ushort param_9)

{
  uint local_40;
  undefined4 uStack_3c;
  undefined2 local_38;
  uint local_30;
  undefined4 uStack_2c;
  ushort local_28;
  undefined4 local_20;
  undefined4 uStack_1c;
  undefined2 local_18;
  
  local_38 = param_5;
  local_28 = param_9 ^ 0x8000;
  local_30 = param_7;
  uStack_2c = param_8;
  local_40 = param_3;
  uStack_3c = param_4;
  FUN_0042084c((undefined8 *)&local_20,&local_40,&local_30);
  *param_1 = local_20;
  param_1[1] = uStack_1c;
  *(undefined2 *)(param_1 + 2) = local_18;
  return;
}

