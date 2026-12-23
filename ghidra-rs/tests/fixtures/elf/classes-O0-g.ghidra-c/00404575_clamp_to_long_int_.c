
/* DWARF original name: clamp_to<long int> */

long clamp_to<long_int>(long v,long lo,long hi)

{
  long hi_local;
  long lo_local;
  long v_local;
  
  if (v < lo) {
    hi = lo;
  }
  else if (v <= hi) {
    hi = v;
  }
  return hi;
}

