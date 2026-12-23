
int clamp_to<int>(int v,int lo,int hi)

{
  int hi_local;
  int lo_local;
  int v_local;
  
  if (v < lo) {
    hi = lo;
  }
  else if (v <= hi) {
    hi = v;
  }
  return hi;
}

