
/* WARNING: Unknown calling convention */

int dispatch(int which,int a,int b)

{
  int local_c;
  
  if ((which < 0) || (2 < which)) {
    local_c = 0;
  }
  else {
    local_c = (*op_table[which])(a,b);
  }
  return local_c;
}

