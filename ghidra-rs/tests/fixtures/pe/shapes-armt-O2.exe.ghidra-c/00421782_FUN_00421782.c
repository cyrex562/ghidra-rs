
undefined8 FUN_00421782(int param_1,uint param_2,int param_3,uint param_4)

{
  uint uVar1;
  
  uVar1 = param_2 & 0x7fffffff;
  return CONCAT44((0x7ff00000 - uVar1) - (uint)(param_1 != 0),
                  (uint)(0x7fefffff < (param_4 & 0x7fffffff) &&
                         (uint)(param_3 == 0) <= 0x7ff00000 - (param_4 & 0x7fffffff) ||
                        0x7fefffff < uVar1 && (uint)(param_1 == 0) <= 0x7ff00000 - uVar1));
}

