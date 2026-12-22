
ulong mod64(ulong param_1,ulong param_2)

{
  if ((param_2 != 0) && (param_1 = param_1 % param_2, param_2 == 0)) {
    trap(7);
  }
  return param_1;
}

