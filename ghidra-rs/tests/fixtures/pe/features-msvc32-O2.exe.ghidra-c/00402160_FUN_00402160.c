
void __cdecl
FUN_00402160(int *param_1,uint param_2,int param_3,uint param_4,int param_5,uint param_6,int param_7
            ,uint param_8,int param_9)

{
  *param_1 = param_6 + param_2;
  param_1[1] = param_7 + param_3 + (uint)CARRY4(param_6,param_2);
  param_1[2] = param_8 + param_4;
  param_1[3] = param_9 + param_5 + (uint)CARRY4(param_8,param_4);
  return;
}

