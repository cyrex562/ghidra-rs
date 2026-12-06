
double apply_unary(double param_1,code *param_2)

{
  double dVar1;
  double dVar2;
  
  dVar1 = (double)(*param_2)(param_1);
  dVar2 = (double)(*param_2)(param_1 + param_1);
  return dVar2 + dVar1;
}

