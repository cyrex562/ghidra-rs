
int FUN_0042af10(uint param_1,int param_2,uint param_3,int param_4)

{
  return ((uint)((int)((param_4 - param_2) - (uint)(param_3 < param_1)) < 0 !=
                (SBORROW4(param_4,param_2) != SBORROW4(param_4 - param_2,(uint)(param_3 < param_1)))
                ) -
         (uint)((int)((param_2 - param_4) - (uint)(param_1 < param_3)) < 0 !=
               (SBORROW4(param_2,param_4) != SBORROW4(param_2 - param_4,(uint)(param_1 < param_3))))
         ) + 1;
}

