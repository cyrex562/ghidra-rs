
int apply(_func_int_int *f,int v)

{
  int iVar1;
  int v_local;
  _func_int_int *f_local;
  
  iVar1 = (*f)(v);
  return iVar1;
}

