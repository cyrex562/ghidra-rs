
i32 __mulvsi3(i32 a,i32 b)

{
  int iVar1;
  
                    /* Unresolved local var: c_int overflow@[???]
                       Unresolved local var: i32 sum@[???] */
  iVar1 = a * b;
  if ((((uint)a < 0x80000000) || (b != -0x80000000)) &&
     ((int)((ulonglong)((longlong)a * (longlong)b) >> 0x20) == iVar1 >> 0x1f)) {
    return iVar1;
  }
  software_udf(0xfdee,0x5d1a8);
  return iVar1;
}

