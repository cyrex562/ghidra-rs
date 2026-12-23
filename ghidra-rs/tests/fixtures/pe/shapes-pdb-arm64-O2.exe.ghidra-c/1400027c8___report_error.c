
void __report_error(char *param_1)

{
  FILE *_File;
  _iobuf *p_Var1;
  char local_38 [56];
  
  _File = (FILE *)__acrt_iob_func(2);
  fwrite("Mingw-w64 runtime failure:\n",0x1b,1,_File);
  p_Var1 = (_iobuf *)__acrt_iob_func(2);
  vfprintf(p_Var1,param_1,local_38);
                    /* WARNING: Subroutine does not return */
  abort();
}

