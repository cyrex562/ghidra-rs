
void pair_add(int *param_1,undefined4 param_2,uint param_3,int param_4,uint param_5,int param_6,
             uint param_7,int param_8,uint param_9,int param_10)

{
  param_1[2] = param_9 + param_5;
  *param_1 = param_7 + param_3;
  param_1[1] = param_8 + param_4 + (uint)CARRY4(param_7,param_3);
  param_1[3] = param_10 + param_6 + (uint)CARRY4(param_9,param_5);
  return;
}

