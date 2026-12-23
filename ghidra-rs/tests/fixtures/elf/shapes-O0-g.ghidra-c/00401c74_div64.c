
longlong div64(longlong a,longlong b)

{
  longlong lVar1;
  longlong b_local;
  longlong a_local;
  
  if (b == 0) {
    lVar1 = 0;
  }
  else {
    lVar1 = a / b;
  }
  return lVar1;
}

