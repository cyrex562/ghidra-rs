
/* WARNING: Unknown calling convention */

int float_to_int_clamped(double d)

{
  int iVar1;
  int iVar2;
  double dVar3;
  
  dVar3 = SUB168((float16)d,0);
  iVar1 = -1000;
  if (-1000.0 <= dVar3) {
    iVar1 = (int)dVar3;
  }
  iVar2 = 1000;
  if (dVar3 <= 1000.0) {
    iVar2 = iVar1;
  }
  return iVar2;
}

