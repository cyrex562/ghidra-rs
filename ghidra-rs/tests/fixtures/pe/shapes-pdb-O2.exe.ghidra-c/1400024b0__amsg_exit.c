
void __cdecl _amsg_exit(int param_1)

{
  _iobuf *p_Var1;
  
  p_Var1 = (_iobuf *)__acrt_iob_func(2);
  fprintf(p_Var1,"runtime error %d\n");
                    /* WARNING: Subroutine does not return */
  _exit(0xff);
}

