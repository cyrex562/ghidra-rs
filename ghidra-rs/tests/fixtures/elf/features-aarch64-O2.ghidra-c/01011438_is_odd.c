
void is_odd(int param_1)

{
  if (param_1 == 0) {
    return;
  }
  is_even(param_1 + -1);
  return;
}

