
undefined8 FUN_140011740(longlong param_1,int param_2)

{
  undefined8 uVar1;
  FILE *_File;
  
  if (0x12 < param_2 + 2U) {
    uVar1 = __acrt_iob_func(2);
    FUN_1400386d0(uVar1,"libunwind: %s - %s\n","getReg","unsupported register");
    _File = (FILE *)__acrt_iob_func(2);
    fflush(_File);
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return *(undefined8 *)(param_1 + *(longlong *)(&DAT_14005a180 + (ulonglong)(param_2 + 2U) * 8));
}

