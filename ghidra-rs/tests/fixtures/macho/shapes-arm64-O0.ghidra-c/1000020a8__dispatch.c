
undefined4 _dispatch(int param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 local_14;
  
  if ((param_1 < 0) || (2 < param_1)) {
    local_14 = 0;
  }
  else {
    local_14 = (*(code *)(&_op_table)[param_1])(param_2,param_3);
  }
  return local_14;
}

