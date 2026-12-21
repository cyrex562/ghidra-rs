
ulong _mod64(ulong param_1,ulong param_2)

{
  ulong local_20;
  
  if (param_2 == 0) {
    local_20 = param_1;
  }
  else {
    local_20 = param_1 % param_2;
  }
  return local_20;
}

