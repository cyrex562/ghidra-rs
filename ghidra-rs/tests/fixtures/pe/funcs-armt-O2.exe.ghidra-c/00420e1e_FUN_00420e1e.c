
bool FUN_00420e1e(int param_1,uint param_2,uint param_3,undefined4 param_4,int param_5,uint param_6,
                 uint param_7)

{
  return 0x7ffe < (param_3 & 0x7fff) &&
         (uint)(param_2 < 0x80000000 || 0x80000000 - param_2 < (uint)(param_1 == 0)) <=
         0x7fff - (param_3 & 0x7fff) ||
         0x7ffe < (param_7 & 0x7fff) &&
         (uint)(param_6 < 0x80000000 || 0x80000000 - param_6 < (uint)(param_5 == 0)) <=
         0x7fff - (param_7 & 0x7fff);
}

