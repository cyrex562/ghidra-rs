
void FUN_100025c0(undefined4 param_1,undefined1 param_2)

{
  FILE *_File;
  undefined4 uVar1;
  
  _File = (FILE *)__acrt_iob_func(2);
  fwrite("Mingw-w64 runtime failure:\n",0x1b,1,_File);
  uVar1 = __acrt_iob_func(2);
  FUN_10035ee0(uVar1,param_1,&param_2);
                    /* WARNING: Subroutine does not return */
  abort();
}

