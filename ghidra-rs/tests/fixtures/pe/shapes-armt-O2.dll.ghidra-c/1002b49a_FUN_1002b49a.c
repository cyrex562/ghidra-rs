
int FUN_1002b49a(uint param_1,uint param_2,uint param_3,int param_4,uint param_5,uint param_6,
                uint param_7,int param_8)

{
  bool bVar1;
  bool bVar2;
  
  bVar1 = (uint)(param_6 < param_2 || param_2 - param_6 < (uint)(param_5 <= param_1)) <=
          param_3 - param_7;
  bVar2 = (uint)(param_2 < param_6 || param_6 - param_2 < (uint)(param_1 <= param_5)) <=
          param_7 - param_3;
  return ((uint)((int)((param_8 - param_4) - (uint)(param_7 <= param_3 && bVar2)) < 0 !=
                (SBORROW4(param_8,param_4) !=
                SBORROW4(param_8 - param_4,(uint)(param_7 <= param_3 && bVar2)))) -
         (uint)((int)((param_4 - param_8) - (uint)(param_3 <= param_7 && bVar1)) < 0 !=
               (SBORROW4(param_4,param_8) !=
               SBORROW4(param_4 - param_8,(uint)(param_3 <= param_7 && bVar1))))) + 1;
}

