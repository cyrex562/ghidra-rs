
void ackermann(int param_1,int param_2)

{
  do {
    if (param_1 == 0) {
      return;
    }
    while (param_2 == 0) {
      param_2 = 1;
      param_1 = param_1 + -1;
      if (param_1 == 0) {
        return;
      }
    }
    param_2 = ackermann(param_1,param_2 + -1);
    param_1 = param_1 + -1;
  } while( true );
}

