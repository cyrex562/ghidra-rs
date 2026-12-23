
/* WARNING: Unknown calling convention */

int dispatch(int which,int a,int b)

{
  int iVar1;
  
  if ((uint)which < 3) {
    iVar1 = (*op_table[which])(a,b);
  }
  else {
    iVar1 = 0;
  }
  return iVar1;
}

