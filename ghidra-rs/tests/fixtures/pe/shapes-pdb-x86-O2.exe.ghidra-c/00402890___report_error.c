
void __cdecl __report_error(char *param_1)

{
  FILE *pFVar1;
  _iobuf *p_Var2;
  char cStack00000008;
  
  pFVar1 = (FILE *)___acrt_iob_func(2);
  fwrite("Mingw-w64 runtime failure:\n",0x1b,1,pFVar1);
  p_Var2 = (_iobuf *)___acrt_iob_func(2);
  vfprintf(p_Var2,param_1,&cStack00000008);
  abort();
  return;
}

