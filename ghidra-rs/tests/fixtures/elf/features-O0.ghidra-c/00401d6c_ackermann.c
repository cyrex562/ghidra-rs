
long ackermann(int param_1,int param_2)

{
  undefined4 uVar1;
  long lVar2;
  
  if (param_1 == 0) {
    lVar2 = (long)(param_2 + 1);
  }
  else if (param_2 == 0) {
    lVar2 = ackermann(param_1 + -1,1);
  }
  else {
    uVar1 = ackermann(param_1,param_2 + -1);
    lVar2 = ackermann(param_1 + -1,uVar1);
  }
  return lVar2;
}

