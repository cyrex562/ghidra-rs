
void FUN_00415ad0(undefined8 *param_1,undefined4 param_2,uint param_3,uint param_4,
                 undefined4 param_5,uint param_6,uint param_7,uint param_8,uint param_9,
                 uint param_10,uint param_11,undefined4 param_12,undefined4 param_13,
                 undefined4 param_14)

{
  uint local_40;
  undefined4 uStack_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined8 local_30;
  undefined8 uStack_28;
  
  local_34 = param_14;
  local_40 = param_11;
  uStack_3c = param_12;
  local_38 = param_13;
  FUN_00415b20((uint *)&local_30,param_5,param_3,param_4,(undefined1 *)param_5,param_6,param_7,
               param_8,param_9,param_10,&local_40);
  *param_1 = local_30;
  param_1[1] = uStack_28;
  return;
}

