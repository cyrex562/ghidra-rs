
void FUN_140038b70(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  FILE *pFVar1;
  undefined8 uVar2;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  pFVar1 = (FILE *)__acrt_iob_func(2);
  fwrite("libc++abi: ",0xb,1,pFVar1);
  uVar2 = __acrt_iob_func(2);
  FUN_140038ae0(uVar2,param_1,&local_res10);
  pFVar1 = (FILE *)__acrt_iob_func(2);
  fputc(10,pFVar1);
                    /* WARNING: Subroutine does not return */
  abort();
}

