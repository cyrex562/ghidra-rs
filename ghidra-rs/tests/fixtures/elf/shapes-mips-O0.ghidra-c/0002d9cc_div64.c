
i64 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  i64 local_24;
  
  if (param_3 == 0 && param_4 == 0) {
    local_24 = 0;
  }
  else {
    local_24 = __divdi3(CONCAT44(param_2,param_1),CONCAT44(param_4,param_3));
  }
  return local_24;
}

