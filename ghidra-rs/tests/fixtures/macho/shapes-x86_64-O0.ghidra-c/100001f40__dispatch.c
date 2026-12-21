
undefined4 _dispatch(int param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 local_c;
  
  if ((param_1 < 0) || (2 < param_1)) {
    local_c = 0;
  }
  else {
    local_c = (*(code *)(&_op_table)[param_1])(param_2,param_3);
  }
  return local_c;
}

