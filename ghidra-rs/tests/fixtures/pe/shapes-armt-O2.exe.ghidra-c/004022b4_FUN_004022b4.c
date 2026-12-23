
void FUN_004022b4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  FILE *_File;
  undefined4 uVar1;
  undefined4 local_c;
  undefined4 uStack_8;
  undefined4 uStack_4;
  
  local_c = param_2;
  uStack_8 = param_3;
  uStack_4 = param_4;
  _File = (FILE *)__acrt_iob_func(2);
  fwrite("Mingw-w64 runtime failure:\n",0x1b,1,_File);
  uVar1 = __acrt_iob_func(2);
  FUN_0042be90(uVar1,param_1,&local_c);
                    /* WARNING: Subroutine does not return */
  abort();
}

