
longlong FUN_140001b00(int param_1,int param_2)

{
  longlong lVar1;
  longlong local_10;
  
  if (param_1 == 0) {
    local_10 = (longlong)(param_2 + 1);
  }
  else if (param_2 == 0) {
    local_10 = FUN_140001b00(param_1 + -1,1);
  }
  else {
    lVar1 = FUN_140001b00(param_1,param_2 + -1);
    local_10 = FUN_140001b00(param_1 + -1,(int)lVar1);
  }
  return local_10;
}

