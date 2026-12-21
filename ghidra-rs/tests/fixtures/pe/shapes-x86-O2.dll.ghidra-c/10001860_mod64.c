
undefined8 __cdecl mod64(uint param_1,uint param_2,uint param_3,uint param_4)

{
  undefined8 uVar1;
  
                    /* 0x1860  24  mod64 */
  uVar1 = CONCAT44(param_2,param_1);
  if (param_3 != 0 || param_4 != 0) {
    uVar1 = FUN_100348f0(param_1,param_2,param_3,param_4);
  }
  return uVar1;
}

