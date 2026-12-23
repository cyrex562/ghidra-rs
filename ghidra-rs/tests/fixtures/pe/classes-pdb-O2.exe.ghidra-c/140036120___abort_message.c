
void __cdecl __abort_message(char *param_1)

{
  FILE *pFVar1;
  _iobuf *p_Var2;
  char local_res10 [24];
  
  pFVar1 = (FILE *)__acrt_iob_func(2);
  fwrite("libc++abi: ",0xb,1,pFVar1);
  p_Var2 = (_iobuf *)__acrt_iob_func(2);
  vfprintf(p_Var2,param_1,local_res10);
  pFVar1 = (FILE *)__acrt_iob_func(2);
  fputc(10,pFVar1);
                    /* WARNING: Subroutine does not return */
  abort();
}

