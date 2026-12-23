
int dispatch(int which,int a,int b)

{
  int local_14;
  
  if ((which < 0) || (2 < which)) {
    local_14 = 0;
  }
  else {
    local_14 = (*op_table[which])(a,b);
  }
  return local_14;
}

