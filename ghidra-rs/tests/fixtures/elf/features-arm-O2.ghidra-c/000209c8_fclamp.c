
float fclamp(float param_1,float param_2,float param_3)

{
  float fVar1;
  
  fVar1 = param_1;
  if (param_3 < param_1) {
    fVar1 = param_3;
  }
  if (param_1 < param_2) {
    fVar1 = param_2;
  }
  return fVar1;
}

