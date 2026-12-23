
int FUN_0042b5ca(uint param_1,uint param_2,uint param_3,uint param_4,uint param_5,uint param_6,
                uint param_7,uint param_8)

{
  return ((uint)(param_8 <= param_4 &&
                (uint)(param_3 < param_7 ||
                      param_7 - param_3 <
                      (uint)(param_2 < param_6 || param_6 - param_2 < (uint)(param_1 <= param_5)))
                <= param_8 - param_4) -
         (uint)(param_4 <= param_8 &&
               (uint)(param_7 < param_3 ||
                     param_3 - param_7 <
                     (uint)(param_6 < param_2 || param_2 - param_6 < (uint)(param_5 <= param_1))) <=
               param_4 - param_8)) + 1;
}

