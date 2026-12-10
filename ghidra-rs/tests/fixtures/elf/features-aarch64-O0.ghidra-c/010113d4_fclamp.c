
float fclamp(float param_1,float param_2,float param_3)

{
  float local_14;
  float local_10;
  
  if (param_2 <= param_1) {
    if (param_1 <= param_3) {
      local_14 = param_1;
    }
    else {
      local_14 = param_3;
    }
    local_10 = local_14;
  }
  else {
    local_10 = param_2;
  }
  return local_10;
}

