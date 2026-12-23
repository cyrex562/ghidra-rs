
bool FUN_004213ac(int param_1,int param_2,int param_3,uint param_4,int param_5,int param_6,
                 int param_7,uint param_8)

{
  return 0x7ffeffff < (param_4 & 0x7fffffff) &&
         (uint)((uint)-param_3 < (uint)((uint)-param_2 < (uint)(param_1 == 0))) <=
         0x7fff0000 - (param_4 & 0x7fffffff) ||
         0x7ffeffff < (param_8 & 0x7fffffff) &&
         (uint)((uint)-param_7 < (uint)((uint)-param_6 < (uint)(param_5 == 0))) <=
         0x7fff0000 - (param_8 & 0x7fffffff);
}

