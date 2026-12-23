
longdouble apply_unary(code *param_1,double param_2)

{
  longdouble lVar1;
  longdouble lVar2;
  
  lVar1 = (longdouble)(*param_1)(param_2);
  lVar2 = (longdouble)(*param_1)(param_2 + param_2);
  return (longdouble)((double)lVar1 + (double)lVar2);
}

