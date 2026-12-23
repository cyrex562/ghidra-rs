
ulonglong FUN_14000d410(ulonglong *param_1)

{
  ulonglong uVar1;
  
  if (param_1 != (ulonglong *)0x0) {
    if (((~(uint)param_1[1] & 0x202) == 0) && (*(char *)((longlong)param_1 + 10) == '\x02')) {
      return param_1[2];
    }
    if (((uint)param_1[1] & 1) == 0) {
      uVar1 = FUN_140033110(param_1,2);
      return uVar1;
    }
  }
  return 0;
}

