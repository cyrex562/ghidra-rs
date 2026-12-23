
void ackermann(int param_1,int param_2)

{
  if (param_1 != 0) {
    do {
      while (param_2 == 0) {
        param_2 = 1;
        param_1 = param_1 + -1;
        if (param_1 == 0) {
          return;
        }
      }
      param_2 = ackermann(param_1,param_2 + -1);
      param_1 = param_1 + -1;
    } while (param_1 != 0);
  }
  return;
}

