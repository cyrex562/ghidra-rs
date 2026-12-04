
undefined4 FUN_140001870(int param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 local_c;
  
  if ((param_1 < 0) || (2 < param_1)) {
    local_c = 0;
  }
  else {
    local_c = (*(code *)(&PTR_FUN_14002a080)[param_1])(param_2,param_3);
  }
  return local_c;
}

