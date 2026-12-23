
/* WARNING: Unknown calling convention */

double lerp(double a,double b,double t)

{
  return SUB168((float16)a,0) + SUB168((float16)t,0) * (SUB168((float16)b,0) - SUB168((float16)a,0))
  ;
}

