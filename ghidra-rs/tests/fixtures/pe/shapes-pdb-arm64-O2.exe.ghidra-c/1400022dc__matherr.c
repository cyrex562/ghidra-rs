
int _matherr(_exception *param_1)

{
  uint uVar1;
  _iobuf *p_Var2;
  ulonglong uVar3;
  
  uVar1 = param_1->type - 1;
  uVar3 = (ulonglong)uVar1;
  if (uVar1 < 6) {
    uVar3 = (ulonglong)*(int *)(&DAT_1400252a4 + uVar3 * 4);
  }
  p_Var2 = (_iobuf *)__acrt_iob_func(uVar3,2);
  fprintf(p_Var2,"_matherr(): %s in %s(%g, %g)  (retval=%g)\n");
  return 0;
}

