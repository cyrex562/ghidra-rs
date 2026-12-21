
undefined4 __cdecl dispatch(uint param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 uVar1;
  
                    /* 0x1730  8  dispatch */
  if (param_1 < 3) {
    uVar1 = (*(code *)(&PTR_LAB_100360c0)[param_1])(param_2,param_3);
    return uVar1;
  }
  return 0;
}

