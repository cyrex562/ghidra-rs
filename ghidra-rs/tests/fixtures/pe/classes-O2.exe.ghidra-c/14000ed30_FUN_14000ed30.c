
undefined8 FUN_14000ed30(longlong param_1,int param_2)

{
  undefined8 uVar1;
  FILE *_File;
  
  if (0x12 < param_2 + 2U) {
    uVar1 = __acrt_iob_func(2);
    FUN_140035c80(uVar1,"libunwind: %s - %s\n","getReg","unsupported register");
    _File = (FILE *)__acrt_iob_func(2);
    fflush(_File);
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return *(undefined8 *)(param_1 + *(longlong *)(&DAT_140057120 + (ulonglong)(param_2 + 2U) * 8));
}

