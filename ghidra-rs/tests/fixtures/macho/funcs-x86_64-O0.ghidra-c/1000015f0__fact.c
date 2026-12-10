
int _fact(int param_1)

{
  int local_10;
  
  if (param_1 < 2) {
    local_10 = 1;
  }
  else {
    local_10 = _fact(param_1 + -1);
    local_10 = param_1 * local_10;
  }
  return local_10;
}

