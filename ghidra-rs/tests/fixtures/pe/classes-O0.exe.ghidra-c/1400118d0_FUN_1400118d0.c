
void FUN_1400118d0(void)

{
  undefined8 uVar1;
  FILE *_File;
  
  uVar1 = __acrt_iob_func(2);
  FUN_1400386d0(uVar1,"libunwind: %s - %s\n","getFloatReg","float registers unimplemented");
  _File = (FILE *)__acrt_iob_func(2);
  fflush(_File);
                    /* WARNING: Subroutine does not return */
  abort();
}

