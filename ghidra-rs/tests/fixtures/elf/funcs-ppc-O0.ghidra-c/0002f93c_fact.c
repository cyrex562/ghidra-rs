
int fact(int param_1)

{
  int local_c;
  
  if (param_1 < 2) {
    local_c = 1;
  }
  else {
    local_c = fact(param_1 + -1);
    local_c = param_1 * local_c;
  }
  return local_c;
}

