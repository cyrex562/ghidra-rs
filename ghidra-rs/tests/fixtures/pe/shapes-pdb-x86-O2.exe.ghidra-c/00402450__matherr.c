
int __cdecl _matherr(_exception *param_1)

{
  _iobuf *p_Var1;
  
  p_Var1 = (_iobuf *)___acrt_iob_func(2);
  fprintf(p_Var1,"_matherr(): %s in %s(%g, %g)  (retval=%g)\n");
  return 0;
}

