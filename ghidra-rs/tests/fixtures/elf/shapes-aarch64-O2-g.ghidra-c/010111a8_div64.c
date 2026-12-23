
longlong div64(longlong a,longlong b)

{
  long lVar1;
  
  if (b == 0) {
    return 0;
  }
  lVar1 = 0;
  if (b != 0) {
    lVar1 = a / b;
  }
  return lVar1;
}

