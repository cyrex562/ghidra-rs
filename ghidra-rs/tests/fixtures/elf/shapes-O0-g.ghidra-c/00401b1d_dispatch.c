
int dispatch(int which,int a,int b)

{
  int iVar1;
  int b_local;
  int a_local;
  int which_local;
  
  if ((which < 0) || (2 < which)) {
    iVar1 = 0;
  }
  else {
    iVar1 = (*op_table[which])(a,b);
  }
  return iVar1;
}

