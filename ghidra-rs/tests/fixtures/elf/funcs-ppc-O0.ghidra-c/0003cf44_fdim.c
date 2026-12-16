
/* WARNING: Unknown calling convention */

f64 fdim(f64 x,f64 y)

{
  undefined4 in__r3;
  undefined4 in__r4;
  
  if (!NAN((double)x)) {
    if (NAN((double)y)) {
      return (f64)CONCAT44(in__r3,in__r4);
    }
    if ((double)x <= (double)y) {
      return (f64)CONCAT44(0x10000,in__r4);
    }
  }
  return (f64)CONCAT44(in__r3,in__r4);
}

