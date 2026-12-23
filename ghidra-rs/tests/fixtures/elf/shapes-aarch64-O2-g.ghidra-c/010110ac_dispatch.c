
int dispatch(int which,int a,int b)

{
  switch(which) {
  case 0:
    return b + a;
  case 1:
    return a - b;
  case 2:
    return b * a;
  default:
    return 0;
  }
}

