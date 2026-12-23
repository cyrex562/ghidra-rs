
int dispatch(int which,int a,int b)

{
  switch(which) {
  case 0:
    return a + b;
  case 1:
    return a - b;
  case 2:
    return a * b;
  default:
    return 0;
  }
}

