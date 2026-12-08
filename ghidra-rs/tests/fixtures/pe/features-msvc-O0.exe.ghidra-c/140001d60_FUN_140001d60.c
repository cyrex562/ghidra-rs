
longlong FUN_140001d60(int param_1,int param_2)

{
  longlong lVar1;
  
  if (param_1 == 0) {
    lVar1 = (longlong)(param_2 + 1);
  }
  else if (param_2 == 0) {
    lVar1 = FUN_140001d60(param_1 + -1,1);
  }
  else {
    lVar1 = FUN_140001d60(param_1,param_2 + -1);
    lVar1 = FUN_140001d60(param_1 + -1,(int)lVar1);
  }
  return lVar1;
}

