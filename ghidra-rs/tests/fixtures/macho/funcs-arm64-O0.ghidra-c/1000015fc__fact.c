
int _fact(int param_1)

{
  int local_18;
  
  if (param_1 < 2) {
    local_18 = 1;
  }
  else {
    local_18 = _fact(param_1 + -1);
    local_18 = param_1 * local_18;
  }
  return local_18;
}

