
i32 __mulosi4(i32 a,i32 b,c_int *overflow)

{
  int iVar1;
  
  iVar1 = a * b;
  *overflow = 0;
  if ((((uint)a < 0x80000000) || (b != -0x80000000)) &&
     ((int)((ulonglong)((longlong)a * (longlong)b) >> 0x20) == iVar1 >> 0x1f)) {
    return iVar1;
  }
  *overflow = 1;
  return iVar1;
}

