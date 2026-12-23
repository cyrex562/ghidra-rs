
void FUN_00429ee8(undefined8 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10,uint *param_11)

{
  undefined4 extraout_r2;
  undefined4 extraout_r3;
  undefined8 uVar1;
  
  uVar1 = FUN_00429f1e(param_3,param_4,param_5,param_6,param_7,param_8,param_9,param_10,param_11);
  *param_1 = uVar1;
  *(undefined4 *)(param_1 + 1) = extraout_r2;
  *(undefined4 *)((int)param_1 + 0xc) = extraout_r3;
  return;
}

