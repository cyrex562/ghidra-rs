
void FUN_140001f00(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  FILE *_File;
  undefined8 uVar1;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  _File = (FILE *)__acrt_iob_func(2);
  fwrite("Mingw-w64 runtime failure:\n",0x1b,1,_File);
  uVar1 = __acrt_iob_func(2);
  FUN_140028e80(uVar1,param_1,&local_res10);
                    /* WARNING: Subroutine does not return */
  abort();
}

