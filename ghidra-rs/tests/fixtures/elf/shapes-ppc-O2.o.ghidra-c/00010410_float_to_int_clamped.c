
int float_to_int_clamped(void)

{
  int iVar1;
  double in_f1;
  
  iVar1 = 1000;
  if ((in_f1 <= 1000.0) && (iVar1 = -1000, -1000.0 <= in_f1)) {
    iVar1 = (int)in_f1;
  }
  return iVar1;
}

