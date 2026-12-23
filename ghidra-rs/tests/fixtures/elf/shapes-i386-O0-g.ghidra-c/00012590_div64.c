
/* WARNING: Unknown calling convention */

longlong div64(longlong a,longlong b)

{
  longlong lVar1;
  
  if (b == 0) {
    lVar1 = 0;
  }
  else {
    lVar1 = __divdi3(a,b);
  }
  return lVar1;
}

