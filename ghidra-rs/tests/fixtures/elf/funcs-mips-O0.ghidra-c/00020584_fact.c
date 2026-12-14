
int fact(int param_1)

{
  int local_14;
  
  if (param_1 < 2) {
    local_14 = 1;
  }
  else {
    local_14 = fact(param_1 + -1);
    local_14 = param_1 * local_14;
  }
  return local_14;
}

